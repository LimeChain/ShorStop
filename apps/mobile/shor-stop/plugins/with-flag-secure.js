// Sets FLAG_SECURE on MainActivity so the Android recents thumbnail,
// screenshots, and screen recordings can't capture in-app content. The
// flag is set in onCreate so it's effective from first frame; no JS
// involvement, no risk of races on backgrounding.

const { withMainActivity } = require('@expo/config-plugins');

const IMPORT_ANCHOR = 'import android.os.Bundle';
const IMPORT_INJECTION = `import android.os.Bundle
import android.view.WindowManager`;

const ONCREATE_ANCHOR = 'setTheme(R.style.AppTheme);';
const ONCREATE_INJECTION = `setTheme(R.style.AppTheme);
    window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)`;

module.exports = function withFlagSecure(config) {
  return withMainActivity(config, modConfig => {
    const src = modConfig.modResults.contents;
    if (src.includes('FLAG_SECURE')) {
      return modConfig;
    }
    if (!src.includes(IMPORT_ANCHOR)) {
      throw new Error('withFlagSecure: import anchor not found in MainActivity.kt');
    }
    if (!src.includes(ONCREATE_ANCHOR)) {
      throw new Error('withFlagSecure: onCreate anchor not found in MainActivity.kt');
    }
    let next = src.replace(IMPORT_ANCHOR, IMPORT_INJECTION);
    next = next.replace(ONCREATE_ANCHOR, ONCREATE_INJECTION);
    return { ...modConfig, modResults: { ...modConfig.modResults, contents: next } };
  });
};
