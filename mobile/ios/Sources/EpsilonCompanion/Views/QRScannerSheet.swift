#if os(iOS)
import EpsilonShared
import AVFoundation
import CoreImage
import PhotosUI
import SwiftUI
import UIKit

/// Live `AVFoundation` QR scanner sheet with automatic Simulator / denied-camera fallback
/// to `PhotosPicker` QR image decoding via `CIDetector` (`PR-08` zero-secret-echo).
struct QRScannerSheet: View {
    let onScanned: (String) -> Void
    let onFallbackToPaste: () -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var cameraStatus: CameraAvailability = .checking
    @State private var selectedPhotoItem: PhotosPickerItem?
    @State private var photoDecodeError: String?

    private enum CameraAvailability: Equatable {
        case checking
        case liveCamera
        case unavailable(String)
    }

    var body: some View {
        NavigationStack {
            ZStack {
                Theme.bgCanvas.ignoresSafeArea()

                switch cameraStatus {
                case .checking:
                    ProgressView("Preparing camera…")
                        .font(.subheadline)
                        .foregroundStyle(Theme.textSecondary)

                case .liveCamera:
                    liveScannerContent

                case .unavailable(let reason):
                    fallbackContent(reason: reason)
                }
            }
            .navigationTitle("Scan Pairing QR")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Cancel") {
                        dismiss()
                    }
                    .frame(minWidth: Theme.minTapTarget, minHeight: Theme.minTapTarget)
                }
            }
            .task {
                await resolveCameraAvailability()
            }
            .onChange(of: selectedPhotoItem) { _, newItem in
                guard let newItem else { return }
                Task {
                    await decodeQRCode(from: newItem)
                }
            }
        }
    }

    // MARK: - Live AVFoundation Camera Content

    private var liveScannerContent: some View {
        VStack(spacing: Theme.Spacing.lg) {
            ZStack {
                QRCameraPreviewController { scannedPayload in
                    onScanned(scannedPayload)
                    dismiss()
                }
                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous)
                        .strokeBorder(Theme.borderDefault, lineWidth: 1)
                )

                RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous)
                    .strokeBorder(Theme.accent, lineWidth: 2)
                    .frame(width: 220, height: 220)
                    .accessibilityHidden(true)
            }
            .frame(maxWidth: .infinity, maxHeight: 380)

            Text("Point your camera at the epsilon-pair://v3# QR code displayed by Epsilon on your Mac (offline v2# codes are also supported).")
                .font(.subheadline)
                .foregroundStyle(Theme.textSecondary)
                .multilineTextAlignment(.center)

            photoImportPicker

            Spacer(minLength: 0)
        }
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.top, Theme.Spacing.md)
    }

    // MARK: - Simulator / Denied Camera Fallback

    private func fallbackContent(reason: String) -> some View {
        VStack(spacing: Theme.Spacing.lg) {
            Image(systemName: "qrcode.viewfinder")
                .font(.largeTitle)
                .foregroundStyle(Theme.accent)
                .accessibilityHidden(true)

            Text("Camera unavailable")
                .font(.title2.weight(.semibold))
                .foregroundStyle(Theme.textPrimary)

            Text(reason)
                .font(.subheadline)
                .foregroundStyle(Theme.textSecondary)
                .multilineTextAlignment(.center)

            if let photoDecodeError {
                Text(photoDecodeError)
                    .font(.caption)
                    .foregroundStyle(Theme.statusError)
                    .multilineTextAlignment(.center)
                    .padding(Theme.Spacing.md)
                    .frame(maxWidth: .infinity)
                    .companionSurface(
                        fill: Theme.statusErrorSoft,
                        cornerRadius: Theme.Radius.row,
                        borderColor: Theme.borderSubtle
                    )
            }

            photoImportPicker

            Button {
                dismiss()
                onFallbackToPaste()
            } label: {
                Text("Paste Pairing URI Instead")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)
                    .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
                    .companionSurface(
                        fill: Theme.bgSurface,
                        cornerRadius: Theme.Radius.row,
                        borderColor: Theme.borderDefault
                    )
            }
            .buttonStyle(.plain)

            Spacer(minLength: 0)
        }
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.top, Theme.Spacing.xl)
    }

    private var photoImportPicker: some View {
        PhotosPicker(selection: $selectedPhotoItem, matching: .images) {
            Label("Import QR Code Image", systemImage: "photo.on.rectangle")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(Theme.accentText)
                .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
                .background(Theme.accentSolid)
                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
        }
        .buttonStyle(.plain)
        .accessibilityHint("Selects a saved screenshot or photo containing a pairing QR code.")
    }

    // MARK: - Camera Authorization & CIDetector Decoding

    @MainActor
    private func resolveCameraAvailability() async {
        #if targetEnvironment(simulator)
        cameraStatus = .unavailable(
            "Live camera capture is unavailable on Simulator. Import a QR image from Photos or paste the pairing URI."
        )
        #else
        guard AVCaptureDevice.default(for: .video) != nil else {
            cameraStatus = .unavailable(
                "No camera hardware detected. Import a QR image from Photos or paste the pairing URI."
            )
            return
        }

        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            cameraStatus = .liveCamera
        case .notDetermined:
            let granted = await AVCaptureDevice.requestAccess(for: .video)
            cameraStatus = granted
                ? .liveCamera
                : .unavailable("Camera permission was denied. Import a QR image from Photos or paste the pairing URI.")
        case .denied, .restricted:
            cameraStatus = .unavailable(
                "Camera access is restricted in Settings. Import a QR image from Photos or paste the pairing URI."
            )
        @unknown default:
            cameraStatus = .unavailable("Camera access is unavailable. Import a QR image or paste the pairing URI.")
        }
        #endif
    }

    @MainActor
    private func decodeQRCode(from item: PhotosPickerItem) async {
        photoDecodeError = nil
        selectedPhotoItem = nil

        guard let data = try? await item.loadTransferable(type: Data.self),
              let ciImage = CIImage(data: data),
              let detector = CIDetector(
                ofType: CIDetectorTypeQRCode,
                context: nil,
                options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]
              )
        else {
            photoDecodeError = "Unable to read the selected image."
            return
        }

        let features = detector.features(in: ciImage).compactMap { $0 as? CIQRCodeFeature }
        guard let payload = features.first?.messageString, !payload.isEmpty else {
            photoDecodeError = "No QR code was found in that image."
            return
        }

        onScanned(payload)
        dismiss()
    }
}

// MARK: - AVFoundation Live Camera Bridge (Swift Strict Concurrency Clean)

private struct QRCameraPreviewController: UIViewControllerRepresentable {
    let onDetected: @MainActor (String) -> Void

    func makeUIViewController(context: Context) -> ScannerViewController {
        ScannerViewController(onDetected: onDetected)
    }

    func updateUIViewController(_ uiViewController: ScannerViewController, context: Context) {}
}

private final class QRCaptureCoordinator: NSObject, AVCaptureMetadataOutputObjectsDelegate, @unchecked Sendable {
    let captureSession = AVCaptureSession()
    private let sessionQueue = DispatchQueue(label: "dev.epsilon.companion.qr.session")
    private let onDetected: @MainActor (String) -> Void
    private var didDeliverResult = false

    init(onDetected: @escaping @MainActor (String) -> Void) {
        self.onDetected = onDetected
        super.init()
    }

    func start() {
        sessionQueue.async { [weak self] in
            self?.configureAndStartOnQueue()
        }
    }

    func stop() {
        sessionQueue.async { [weak self] in
            guard let self else { return }
            if self.captureSession.isRunning {
                self.captureSession.stopRunning()
            }
        }
    }

    private func configureAndStartOnQueue() {
        guard !captureSession.isRunning else { return }
        guard configureOnQueue() else { return }
        captureSession.startRunning()
    }

    private func configureOnQueue() -> Bool {
        captureSession.beginConfiguration()
        defer { captureSession.commitConfiguration() }

        if captureSession.inputs.isEmpty {
            guard let device = AVCaptureDevice.default(for: .video),
                  let input = try? AVCaptureDeviceInput(device: device),
                  captureSession.canAddInput(input)
            else {
                return false
            }
            captureSession.addInput(input)
        }

        if captureSession.outputs.isEmpty {
            let metadataOutput = AVCaptureMetadataOutput()
            guard captureSession.canAddOutput(metadataOutput) else { return false }
            captureSession.addOutput(metadataOutput)
            metadataOutput.setMetadataObjectsDelegate(self, queue: sessionQueue)
            if metadataOutput.availableMetadataObjectTypes.contains(.qr) {
                metadataOutput.metadataObjectTypes = [.qr]
            }
        }

        return true
    }

    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard !didDeliverResult,
              let readable = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
              readable.type == .qr,
              let value = readable.stringValue,
              !value.isEmpty
        else {
            return
        }

        didDeliverResult = true
        if captureSession.isRunning {
            captureSession.stopRunning()
        }

        let callback = onDetected
        Task { @MainActor in
            callback(value)
        }
    }
}

private final class ScannerViewController: UIViewController {
    private let coordinator: QRCaptureCoordinator
    private var previewLayer: AVCaptureVideoPreviewLayer?

    init(onDetected: @escaping @MainActor (String) -> Void) {
        self.coordinator = QRCaptureCoordinator(onDetected: onDetected)
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black

        let preview = AVCaptureVideoPreviewLayer(session: coordinator.captureSession)
        preview.videoGravity = .resizeAspectFill
        preview.frame = view.bounds
        view.layer.addSublayer(preview)
        previewLayer = preview

        coordinator.start()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        coordinator.stop()
    }
}
#endif
