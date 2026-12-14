/** Where the console talks to the ingest service, and with which key. */
export const API_BASE = 'http://localhost:8000';

/**
 * Sent as `X-API-Key`. Vite inlines this into the browser bundle, so it is public
 * to anyone who loads the console — treat the dev console as a trusted-network
 * tool and never deploy it with a production key.
 */
export const API_KEY = import.meta.env.VITE_API_KEY || '';

/**
 * Console build version, shown in the rail, the sign-in card and the error
 * screen. It comes from `package.json` through a Vite `define`, so bumping the
 * package version moves every label — there is no literal to keep in sync.
 */
declare const __APP_VERSION__: string;

export const CONSOLE_VERSION =
  typeof __APP_VERSION__ === 'string' ? __APP_VERSION__ : '0.0.0-dev';
