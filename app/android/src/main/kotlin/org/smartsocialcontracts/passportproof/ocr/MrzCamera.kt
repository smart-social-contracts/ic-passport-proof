package org.smartsocialcontracts.passportproof.ocr

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.graphics.ImageFormat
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
import org.smartsocialcontracts.passportproof.core.mrz.FrameCrop
import org.smartsocialcontracts.passportproof.core.mrz.GrayImage

/**
 * The back camera with Camera2 (a framework API: no CameraX, no Play services), showing a preview and handing the band
 * where the machine readable zone is expected, upright and in grey, to [onBand] about twice a second. [onBand] runs on
 * the camera's own thread and may take its time: frames that arrive meanwhile are dropped. Frames live in memory only.
 * The camera is used for nothing else (R7), and only while this screen is shown.
 */
class MrzCamera(
    private val activity: Activity,
    private val view: TextureView,
    private val onBand: (GrayImage) -> Unit,
    private val onFailure: (String) -> Unit,
) {
    private val thread = HandlerThread("mrz-camera").apply { start() }
    private val handler = Handler(thread.looper)
    private var device: CameraDevice? = null
    private var session: CameraCaptureSession? = null
    private var reader: ImageReader? = null
    private var surface: Surface? = null
    private var rotation = 0
    private var lastFrameAt = 0L
    @Volatile private var closed = false

    /** Opens the camera once the preview surface exists. The CAMERA permission must be held. */
    fun start() {
        if (view.isAvailable) {
            open()
        } else {
            view.surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                override fun onSurfaceTextureAvailable(texture: SurfaceTexture, width: Int, height: Int) = open()
                override fun onSurfaceTextureSizeChanged(texture: SurfaceTexture, width: Int, height: Int) = Unit
                override fun onSurfaceTextureDestroyed(texture: SurfaceTexture) = true
                override fun onSurfaceTextureUpdated(texture: SurfaceTexture) = Unit
            }
        }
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
                ?: return onFailure("This phone has no back camera.")
            val characteristics = manager.getCameraCharacteristics(id)
            val sizes = characteristics.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)?.getOutputSizes(ImageFormat.YUV_420_888).orEmpty()
            val size = pickSize(sizes, view.width, view.height) ?: return onFailure("The camera has no usable picture size.")
            rotation = (characteristics.get(CameraCharacteristics.SENSOR_ORIENTATION)!! - displayDegrees() + 360) % 360
            reader = ImageReader.newInstance(size.width, size.height, ImageFormat.YUV_420_888, 2).also { it.setOnImageAvailableListener(::onImage, handler) }
            val texture = view.surfaceTexture!!.apply { setDefaultBufferSize(size.width, size.height) }
            surface = Surface(texture)
            manager.openCamera(id, object : CameraDevice.StateCallback() {
                override fun onOpened(camera: CameraDevice) {
                    if (closed) return camera.close()
                    device = camera
                    createSession(camera)
                }

                override fun onDisconnected(camera: CameraDevice) = camera.close()
                override fun onError(camera: CameraDevice, error: Int) {
                    camera.close()
                    onFailure("The camera could not be opened (error $error).")
                }
            }, handler)
        } catch (e: Exception) {
            onFailure("The camera could not be opened.")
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

                override fun onConfigureFailed(configured: CameraCaptureSession) = onFailure("The camera could not start.")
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
            onBand(FrameCrop.band(luma, plane.rowStride, image.width, image.height, rotation))
        } finally {
            image.close()
        }
    }

    @Suppress("DEPRECATION") // Display.getRotation through the window manager works on every API level.
    private fun displayDegrees(): Int = when (activity.windowManager.defaultDisplay.rotation) {
        Surface.ROTATION_90 -> 90
        Surface.ROTATION_180 -> 180
        Surface.ROTATION_270 -> 270
        else -> 0
    }

    /** The largest picture of the shape of the view, up to 1920 x 1080: more pixels only slow the OCR down. */
    private fun pickSize(sizes: Array<out Size>, viewWidth: Int, viewHeight: Int): Size? {
        val target = if (viewWidth > 0 && viewHeight > 0) viewWidth.toDouble() / viewHeight else 16.0 / 9
        val usable = sizes.filter { it.width * it.height <= 1920 * 1080 }
        return usable.minWithOrNull(compareBy<Size> { Math.abs(it.width.toDouble() / it.height - target) > 0.1 }.thenByDescending { it.width * it.height })
    }

    private companion object {
        const val FRAME_INTERVAL_MS = 500L
    }
}
