/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** API key sent to the ingest service as `X-API-Key`. Public to anyone who loads the console. */
  readonly VITE_API_KEY?: string;
  /** Google OAuth 2.0 web client id. When set, the console signs analysts in with Google. */
  readonly VITE_GOOGLE_CLIENT_ID?: string;
  /** "true" enables the credential form in a production build. Leave unset unless the API checks passwords. */
  readonly VITE_ALLOW_PASSWORD_AUTH?: string;
  /** Where the sign-in notice's "what we keep" link goes. Defaults to the project notice. */
  readonly VITE_PRIVACY_URL?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}

/** Injected by Vite from package.json — see vite.config.ts. */
declare const __APP_VERSION__: string;
