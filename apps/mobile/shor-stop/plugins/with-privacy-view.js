// iOS multitasking thumbnail privacy cover. UIKit captures the snapshot
// in `applicationWillResignActive`, which fires BEFORE AppState
// 'background' reaches JS — by the time React could re-render an
// overlay, the snapshot is already taken. We instead install a native
// UIView on the key window at resign-active and remove it on
// did-become-active. The React tree underneath is untouched, so any
// in-flight work (ZK proof generation, etc.) continues across a brief
// background.

const { withAppDelegate } = require('@expo/config-plugins');

const PROPERTY_ANCHOR = 'var reactNativeFactory: RCTReactNativeFactory?';
const PROPERTY_INJECTION = `var reactNativeFactory: RCTReactNativeFactory?
  var privacyView: UIView?`;

const METHODS_INJECTION = `
  override func applicationWillResignActive(_ application: UIApplication) {
    super.applicationWillResignActive(application)
    // Defensive: re-entrant resign-active calls (e.g. system alert ->
    // Control Center -> app switcher) would otherwise stack multiple
    // privacy views in the window subview tree, with only the latest
    // tracked in privacyView. Strip any leftover first.
    privacyView?.removeFromSuperview()
    privacyView = nil
    guard let window = window else { return }
    let view = UIView(frame: window.bounds)
    view.backgroundColor = UIColor.black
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
    // Inject the override methods just before ReactNativeDelegate by
    // walking back to the closing brace of AppDelegate.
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
