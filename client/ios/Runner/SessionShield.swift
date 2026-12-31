import UIKit

/// One instance per window. Install before adding account views. Scene delegate
/// forwards lifecycle callbacks. Losing focus must never resume a previous epoch.
@MainActor
final class SessionShield {
    private weak var window: UIWindow?
    private let curtain = UIView()
    private let suspend: () -> Void
    private var revision: UInt64 = 0
    private var active = false

    init(window: UIWindow, suspend: @escaping () -> Void) {
        self.window = window
        self.suspend = suspend
        curtain.backgroundColor = .systemBackground
        curtain.isOpaque = true
        curtain.accessibilityViewIsModal = true
        curtain.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        conceal()
    }

    private func conceal() {
        guard let window else { return }
        UIView.performWithoutAnimation {
            window.endEditing(true)
            curtain.frame = window.bounds
            if curtain.superview !== window { window.addSubview(curtain) }
            window.bringSubviewToFront(curtain)
            curtain.isHidden = false
            window.layoutIfNeeded()
        }
    }

    func sceneWillResignActive() {
        active = false
        revision += 1
        conceal()
        suspend()
    }

    func sceneDidEnterBackground() {
        if active { sceneWillResignActive() } else { conceal() }
    }

    func sceneDidBecomeActive() -> UInt64 {
        conceal()
        active = true
        revision += 1
        return revision
    }

    /// Acknowledges a lock frame, NOT successful PIN authentication.
    func lockScreenDidRender(revision token: UInt64) {
        guard active, token == revision, let window,
              window.windowScene?.activationState == .foregroundActive else { return }
        curtain.removeFromSuperview()
    }
}
