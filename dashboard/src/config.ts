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
 * screen. Bump it in one place — package.json — and the three labels follow.
 */
export const CONSOLE_VERSION = import.meta.env.VITE_CONSOLE_VERSION || '0.2.0';
