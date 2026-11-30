This app is free software under the Apache License 2.0 (Apache-2.0.txt). It uses the following third-party software.
The source code of this app, and the exact source of the libraries below, are published next to every release.

JMRTD 0.8.10 and SCUBA 0.1.0 (scuba-smartcards, scuba-sc-android)
  Reads the passport chip. GNU Lesser General Public License version 3 or later (LGPL-3.0.txt, GPL-3.0.txt).
  Used unmodified. Copyright the JMRTD and SCUBA authors. Source: jmrtd-0.8.10-sources.jar and the scuba sources
  jars on Maven Central, also attached to each release. You may replace these libraries and rebuild the app: the
  whole app is open source and builds reproducibly.

cert-cvc 1.4.13 (org.ejbca.cvc)
  Used by JMRTD. GNU Lesser General Public License version 2.1 (LGPL-2.1.txt). Used unmodified.

BouncyCastle 1.87 (bcprov, bcutil)
  Cryptography and the BLS12-381 pairing. MIT licence. Copyright (c) The Legion of the Bouncy Castle Inc.

ZXing core 3.5.4 (com.google.zxing:core)
  Reads the QR code of a request. Apache License 2.0 (Apache-2.0.txt). Copyright the ZXing authors. Used unmodified,
  from Maven Central. Plain Java: it is not a Google service and talks to nothing.

Kotlin standard library 2.2.21
  Apache License 2.0.

Tesseract 5.5.1, Leptonica 1.85.0, libjpeg v9f, libpng 1.6.48 (reading the machine readable zone with the camera)
  Built from source in this app's pipeline, from the sources of Tesseract4Android (Apache-2.0, Copyright Adaptech s.r.o.)
  at a pinned commit. Tesseract: Apache License 2.0 (Tesseract-Apache-2.0-LICENSE.txt). Leptonica: BSD-style
  (Leptonica.txt). libjpeg: the licence of the Independent JPEG Group (libjpeg-IJG-README.txt): this software is based in
  part on the work of the Independent JPEG Group. libpng: the libpng licence (libpng.txt).

OpenJPEG 2.5.4 (reading the photo of a passport, which is a JPEG 2000 picture on many passports)
  Built from source in this app's pipeline, at a pinned commit of the uclouvain/openjpeg project, with a few lines of
  JNI glue of our own. BSD 2-Clause licence (OpenJPEG-BSD-2-Clause.txt). Copyright (c) 2002-2014 Universite catholique de
  Louvain (UCL), Professor Benoit Macq, Antonin Descampe, Francois-Olivier Devaux, Herve Drolon, Yannick Verschueren,
  David Janssens; Centre National d'Etudes Spatiales (CNES); CS Systemes d'Information. It decodes from memory and
  opens no file and no connection.

MRZ language data (mrz.traineddata)
  tessdata_best of DoubangoTelecom/tesseractMRZ, BSD 3-Clause (Doubango-tesseractMRZ-BSD-3-Clause.txt), Copyright (c) 2019
  DoubangoTelecom. Pinned by commit and SHA-256; see docs/design/mrz-ocr.md in the source.

Test data and ideas
  The retry and timeout policy for reading the chip follows ideas of the Apache-2.0 licensed Android NFC module of
  the zkpassport/mobile-app project. No code was copied.

The MIT licence of BouncyCastle: Permission is hereby granted, free of charge, to any person obtaining a copy of this
software and associated documentation files (the "Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the
Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions: The
above copyright notice and this permission notice shall be included in all copies or substantial portions of the
Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
