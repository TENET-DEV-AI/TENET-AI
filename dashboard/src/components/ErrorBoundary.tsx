import { Component, type ErrorInfo, type ReactNode } from 'react';

interface Props {
  children: ReactNode;
}

interface State {
  error: Error | null;
}

/**
 * Last line of defence: if a render throws, the analyst gets a page that says so
 * and a way out, rather than a white screen. Errors are logged to the console
 * with the component stack so a bug report has something to go on.
 */
export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error('Console render failed:', error, info.componentStack);
  }

  render() {
    const { error } = this.state;
    if (!error) return this.props.children;

    return (
      <div className="auth">
        <div className="plate">
          <div className="brand">
            <svg className="mk" viewBox="0 0 100 100" width="30" height="30" aria-hidden="true">
              <circle cx="50" cy="50" r="42.5" fill="none" stroke="currentColor" strokeWidth="4.5" />
              <path d="M24 26H76V34H54V64H46V34H24Z" fill="currentColor" />
              <path d="M46 66H54V76H46Z" fill="#E1593C" />
            </svg>
            <div>
              <b style={{ fontFamily: 'var(--f-display)', fontSize: 17, display: 'block', lineHeight: 1.1 }}>TENET AI</b>
              <span className="lbl">console · 0.2.0</span>
            </div>
          </div>

          <div className="mark">
            <h2>
              The console
              <br />
              <em>stopped.</em>
            </h2>
            <p>
              Something threw while drawing this view. Your data is on the server, not in this tab — reloading
              picks up where the last poll left off.
            </p>
          </div>

          <ul>
            <li>Nothing was written to the API</li>
            <li>Reload is safe</li>
            <li>Report it with the message below</li>
          </ul>
        </div>

        <div className="pane">
          <div className="card">
            <div className="hd">
              <span className="badge">Console error</span>
              <h1>This view could not render</h1>
              <p className="hint" style={{ marginTop: 8, lineHeight: 1.65 }}>
                Reload to try again. If it keeps happening, the message below is what a maintainer needs.
              </p>
            </div>

            <div className="err" role="alert">
              <span>{error.message || 'Unknown error'}</span>
            </div>

            <button className="btn" type="button" onClick={() => window.location.reload()}>
              Reload the console
            </button>

            <a
              className="btn ghost"
              href="https://github.com/TENET-DEV-AI/TENET-AI/issues/new"
              target="_blank"
              rel="noreferrer"
              style={{ textAlign: 'center' }}
            >
              Report this
            </a>

            <p className="help">
              Full details are in the browser console — open developer tools, copy the red block, and include it.
            </p>
          </div>
        </div>
      </div>
    );
  }
}
