// iOS multitasking thumbnail privacy cover. The system captures the
// app-switcher snapshot AFTER `applicationDidEnterBackground` returns
// (per Apple's UIApplicationDelegate docs), so installing the cover
// there guarantees it's in the snapshot. We deliberately do NOT use
// `applicationWillResignActive` — that fires on system alerts (Face
// ID prompts, push permission, document picker) too, and would cover
// the unlock UI while Face ID is on screen.
//
// The cover is a UIVisualEffectView with a thick material blur, per
// Apple HIG and matching what Wallet / Settings show in the switcher.
// It's added to the key window's view hierarchy, so the React tree
// underneath keeps running — any in-flight work (ZK proof generation)
// survives a brief background.

const { withAppDelegate } = require('@expo/config-plugins');

const PROPERTY_ANCHOR = 'var reactNativeFactory: RCTReactNativeFactory?';
const PROPERTY_INJECTION = `var reactNativeFactory: RCTReactNativeFactory?
  var privacyView: UIView?`;

const METHODS_INJECTION = `
  override func applicationDidEnterBackground(_ application: UIApplication) {
    super.applicationDidEnterBackground(application)
    privacyView?.removeFromSuperview()
    privacyView = nil
    guard let window = window else { return }
    let blur = UIBlurEffect(style: .systemThickMaterial)
    let view = UIVisualEffectView(effect: blur)
    view.frame = window.bounds
    view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    window.addSubview(view)
    window.bringSubviewToFront(view)
    privacyView = view
  }

  override func applicationDidBecomeActive(_ application: UIApplication) {
    super.applicationDidBecomeActive(application)
    privacyView?.removeFromSuperview()
    privacyView = nil
  }

`;

const REACT_DELEGATE_ANCHOR = 'class ReactNativeDelegate:';

module.exports = function withPrivacyView(config) {
  return withAppDelegate(config, modConfig => {
    let src = modConfig.modResults.contents;
    if (src.includes('privacyView')) {
      return modConfig;
    }
    if (!src.includes(PROPERTY_ANCHOR)) {
      throw new Error('withPrivacyView: property anchor not found in AppDelegate.swift');
    }
    src = src.replace(PROPERTY_ANCHOR, PROPERTY_INJECTION);
    const delegateIdx = src.indexOf(REACT_DELEGATE_ANCHOR);
    if (delegateIdx === -1) {
      throw new Error('withPrivacyView: ReactNativeDelegate anchor not found');
    }
    const before = src.slice(0, delegateIdx);
    const lastBrace = before.lastIndexOf('}');
    if (lastBrace === -1) {
      throw new Error('withPrivacyView: AppDelegate closing brace not found');
    }
    const inserted = before.slice(0, lastBrace) + METHODS_INJECTION + before.slice(lastBrace);
    src = inserted + src.slice(delegateIdx);
    return { ...modConfig, modResults: { ...modConfig.modResults, contents: src } };
  });
};
