// Clean-room MIT pinned Vanessa Automation artifact defaults (official GitHub releases + SHA-256).
// Single-file build `vanessa-automation-single.epf` is self-contained and requires no sidecar directories.

export const VANESSA_PINNED_VERSION = '1.2.043.54';
export const VANESSA_EPF_FILE = `vanessa-automation-single.${VANESSA_PINNED_VERSION}.epf`;
export const VANESSA_EPF_SHA256 = 'eb93620e3856cbbcc055d0b43183f02ea11750b0b7a483d8ea9e86d139b894d8';
export const VANESSA_EPF_GITHUB_ZIP_URL = `https://github.com/Pr-Mex/vanessa-automation/releases/download/${VANESSA_PINNED_VERSION}/vanessa-automation-single.${VANESSA_PINNED_VERSION}.zip`;
export const VANESSA_EPF_GITHUB_ZIP_SHA256 = '93c090a3e577db45fa101c5abd5f75cef5299a65131bb3d9f52c280e97fc0982';
export const VANESSA_EPF_ZIP_ENTRY = 'vanessa-automation-single.epf';

export const VA_EXTENSION_PINNED_VERSION = '1.46';
export const VA_EXTENSION_CFE_FILE = `VAExtension.${VA_EXTENSION_PINNED_VERSION}.cfe`;
export const VA_EXTENSION_CFE_SHA256 = '826a4a14ff69aacff144527979b17700519d9cb314364c8377eecd33bc1166fa';
export const VA_EXTENSION_GITHUB_URL = `https://github.com/Pr-Mex/vanessa-automation/releases/download/${VANESSA_PINNED_VERSION}/${VA_EXTENSION_CFE_FILE}`;

/** Known verified SHA-256 digests by canonical release filename. */
export const VANESSA_KNOWN_SHA256 = Object.freeze({
  [VANESSA_EPF_FILE]: VANESSA_EPF_SHA256,
  [`vanessa-automation.${VANESSA_PINNED_VERSION}.epf`]: 'd102807697eeefef9be35d1a763c293a0074820692663267653aa6517126793b',
  [VA_EXTENSION_CFE_FILE]: VA_EXTENSION_CFE_SHA256,
});

export const DEFAULT_VANESSA_FEATURES_DIR = 'tests\\features';
export const DEFAULT_VANESSA_EXTENSION = 'VAExtension';
export const DEFAULT_TEST_CLIENT_PORT = 48100;

/**
 * Default Vanessa Automation runner configuration (official GitHub artifacts only; no OS UI auto-clicker).
 * Rely on 1C `conf.cfg` (`DisableUnsafeActionProtection`) to allow opening local test `.epf` safely.
 */
export const VANESSA_DEFAULTS = Object.freeze({
  vanessaFeaturesDir: DEFAULT_VANESSA_FEATURES_DIR,
  vanessaEpfPath: '',
  vanessaEpfUrl: VANESSA_EPF_GITHUB_ZIP_URL,
  vanessaEpfSha256: VANESSA_EPF_SHA256,
  vanessaExtensionName: DEFAULT_VANESSA_EXTENSION,
  vanessaExtensionCfePath: '',
  vanessaExtensionCfeUrl: VA_EXTENSION_GITHUB_URL,
  vanessaExtensionCfeSha256: VA_EXTENSION_CFE_SHA256,
  vanessaTestClientPort: DEFAULT_TEST_CLIENT_PORT,
});

export function normalizeVanessaConfig(saved = {}) {
  const out = {};
  for (const [key, def] of Object.entries(VANESSA_DEFAULTS)) {
    const raw = saved?.[key];
    if (key === 'vanessaTestClientPort') {
      const n = Number(raw);
      out[key] = Number.isInteger(n) && n >= 1024 && n <= 65535 ? n : def;
      continue;
    }
    const v = typeof raw === 'string' ? raw.trim() : '';
    out[key] = v || def;
  }
  return out;
}
