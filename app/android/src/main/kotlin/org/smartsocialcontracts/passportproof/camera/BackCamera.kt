package org.smartsocialcontracts.passportproof.camera

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.graphics.ImageFormat
import android.graphics.Matrix
import android.graphics.RectF
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.util.Size
import android.view.Surface
import android.view.TextureView

/** Why the camera cannot be used. The screen has a sentence for each, in every language. */
enum class CameraFailure { NO_BACK_CAMERA, NO_PICTURE_SIZE, NOT_OPENED, NOT_STARTED }

/** The brightness plane of one camera frame: rows of [rowStride] bytes. [rotation] is the degrees that turn it upright. */
class Frame(val luma: ByteArray, val rowStride: Int, val width: Int, val height: Int, val rotation: Int)

/**
 * The back camera with Camera2 (a framework API: no CameraX, no Play services), showing a preview and handing a frame's
 * brightness to [onFrame] about twice a second. [onFrame] runs on the camera's own thread and may take its time: frames
 * that arrive meanwhile are dropped. Frames live in memory only. The camera reads the machine readable zone and the QR
 * code of a request and nothing else (R7), and only while one of those two screens is shown.
 */
class BackCamera(
    private val activity: Activity,
    private val view: TextureView,
    private val onFrame: (Frame) -> Unit,
    private val onFailure: (CameraFailure) -> Unit,
) {
    private val thread = HandlerThread("camera").apply { start() }
    private val handler = Handler(thread.looper)
    private var device: CameraDevice? = null
    private var session: CameraCaptureSession? = null
    private var reader: ImageReader? = null
    private var surface: Surface? = null
    /** Degrees that turn a frame upright; read on the camera thread, set on the main thread. */
    @Volatile private var rotation = 0
    private var sensorOrientation = 90
    private var previewSize: Size? = null
    private var lastFrameAt = 0L
    @Volatile private var closed = false

    /** Opens the camera once the preview surface exists. The CAMERA permission must be held. */
    fun start() {
        view.surfaceTextureListener = object : TextureView.SurfaceTextureListener {
            override fun onSurfaceTextureAvailable(texture: SurfaceTexture, width: Int, height: Int) = open()
            // The screen turns to landscape after it is shown, so the view can change size while the camera runs.
            override fun onSurfaceTextureSizeChanged(texture: SurfaceTexture, width: Int, height: Int) = orient()
            override fun onSurfaceTextureDestroyed(texture: SurfaceTexture) = true
            override fun onSurfaceTextureUpdated(texture: SurfaceTexture) = Unit
        }
        if (view.isAvailable) open()
    }

    fun stop() {
        closed = true
        session?.close()
        device?.close()
        reader?.close()
        surface?.release()
        thread.quitSafely()
    }

    @SuppressLint("MissingPermission") // The caller asks for the permission before it starts the camera.
    private fun open() {
        try {
            val manager = activity.getSystemService(Context.CAMERA_SERVICE) as CameraManager
            val id = manager.cameraIdList.firstOrNull { manager.getCameraCharacteristics(it).get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_BACK }
                ?: return onFailure(CameraFailure.NO_BACK_CAMERA)
            val characteristics = manager.getCameraCharacteristics(id)
            val sizes = characteristics.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)?.getOutputSizes(ImageFormat.YUV_420_888).orEmpty()
            val size = pickSize(sizes, view.width, view.height) ?: return onFailure(CameraFailure.NO_PICTURE_SIZE)
            sensorOrientation = characteristics.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 90
            previewSize = size
            reader = ImageReader.newInstance(size.width, size.height, ImageFormat.YUV_420_888, 2).also { it.setOnImageAvailableListener(::onImage, handler) }
            val texture = view.surfaceTexture!!.apply { setDefaultBufferSize(size.width, size.height) }
            surface = Surface(texture)
            orient()
            manager.openCamera(id, object : CameraDevice.StateCallback() {
                override fun onOpened(camera: CameraDevice) {
                    if (closed) return camera.close()
                    device = camera
                    createSession(camera)
                }

                override fun onDisconnected(camera: CameraDevice) = camera.close()
                override fun onError(camera: CameraDevice, error: Int) {
                    camera.close()
                    onFailure(CameraFailure.NOT_OPENED)
                }
            }, handler)
        } catch (e: Exception) {
            onFailure(CameraFailure.NOT_OPENED)
        }
    }

    @Suppress("DEPRECATION") // The SessionConfiguration form needs API 28; the app supports 24.
    private fun createSession(camera: CameraDevice) {
        val targets = listOf(surface!!, reader!!.surface)
        camera.createCaptureSession(
            targets,
            object : CameraCaptureSession.StateCallback() {
                override fun onConfigured(configured: CameraCaptureSession) {
                    if (closed) return configured.close()
                    session = configured
                    val request = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                        targets.forEach(::addTarget)
                        set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
                    }.build()
                    configured.setRepeatingRequest(request, null, handler)
                }

                override fun onConfigureFailed(configured: CameraCaptureSession) = onFailure(CameraFailure.NOT_STARTED)
            },
            handler,
        )
    }

    private fun onImage(imageReader: ImageReader) {
        val image = imageReader.acquireLatestImage() ?: return
        try {
            val now = System.currentTimeMillis()
            if (closed || now - lastFrameAt < FRAME_INTERVAL_MS) return
            lastFrameAt = now
            val plane = image.planes[0]
            val luma = ByteArray(plane.buffer.remaining()).also { plane.buffer.get(it) }
            onFrame(Frame(luma, plane.rowStride, image.width, image.height, rotation))
        } finally {
            image.close()
        }
    }

    /**
     * Fits the preview to the view for the display's current rotation, and sets the rotation that turns frames upright
     * for the OCR. Through a TextureView, Camera2 delivers the preview upright for the phone's natural (portrait)
     * orientation only. This screen is landscape, so the preview is turned and scaled here (as in Google's Camera2Basic
     * sample); without it the picture shows turned by 90 degrees and squashed. Runs on the main thread.
     */
    private fun orient() {
        val display = displayDegrees()
        rotation = (sensorOrientation - display + 360) % 360
        val size = previewSize ?: return
        val w = view.width.toFloat()
        val h = view.height.toFloat()
        if (w <= 0f || h <= 0f) return
        val cx = w / 2
        val cy = h / 2
        val matrix = Matrix()
        if (display == 90 || display == 270) {
            val bufferRect = RectF(0f, 0f, size.height.toFloat(), size.width.toFloat())
            bufferRect.offset(cx - bufferRect.centerX(), cy - bufferRect.centerY())
            matrix.setRectToRect(RectF(0f, 0f, w, h), bufferRect, Matrix.ScaleToFit.FILL)
            val scale = maxOf(h / size.height, w / size.width) // fill the view, cropping the longer side
            matrix.postScale(scale, scale, cx, cy)
            matrix.postRotate(display - 180f, cx, cy)
        } else if (display == 180) {
            matrix.postRotate(180f, cx, cy)
        }
        view.setTransform(matrix)
    }

    @Suppress("DEPRECATION") // Display.getRotation through the window manager works on every API level.
    private fun displayDegrees(): Int = when (activity.windowManager.defaultDisplay.rotation) {
        Surface.ROTATION_90 -> 90
        Surface.ROTATION_180 -> 180
        Surface.ROTATION_270 -> 270
        else -> 0
    }

    /** The largest picture of the shape of the view, up to 1920 x 1080: more pixels only slow the reading down. */
    private fun pickSize(sizes: Array<out Size>, viewWidth: Int, viewHeight: Int): Size? {
        val target = if (viewWidth > 0 && viewHeight > 0) viewWidth.toDouble() / viewHeight else 16.0 / 9
        val usable = sizes.filter { it.width * it.height <= 1920 * 1080 }
        return usable.minWithOrNull(compareBy<Size> { Math.abs(it.width.toDouble() / it.height - target) > 0.1 }.thenByDescending { it.width * it.height })
    }

    private companion object {
        const val FRAME_INTERVAL_MS = 500L
    }
}
