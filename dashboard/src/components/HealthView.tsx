import type { SecurityEvent, Stats } from '../types/security';
import { HealthPanel } from './HealthPanel';
import { SignInPanel } from './SignInPanel';

interface HealthViewProps {
  health: { ingest: boolean; analyzer: boolean };
  /** null when `/v1/stats` could not be read — zeros would be a lie. */
  stats: Stats | null;
  events: SecurityEvent[];
}

export function HealthView({ health, stats, events }: HealthViewProps) {
  // One source per number: the server stats when they exist, the loaded events otherwise.
  const blocked = stats ? stats.blocked_count : events.filter(e => e.blocked).length;
  const models = [...new Set(events.map(e => e.model))];
  const sources = [...new Set(events.map(e => e.source_type))];

  return (
    <section className="view on" aria-label="System health">
      <div className="view-head">
        <h2>System health</h2>
        <span className="lbl">{health.ingest && health.analyzer ? 'all services reachable' : 'degraded'}</span>
      </div>
      <div className="grid2">
        <section className="panel">
          <div className="hd">
            <h2>Services</h2>
            <span className="lbl">polled every 10s</span>
          </div>
          <div className="bd">
            <HealthPanel
              ingest={health.ingest}
              analyzer={health.analyzer}
              queueDepth={null}
              eventsCount={events.length}
              blockedCount={blocked}
            />
          </div>
        </section>
        <section className="panel">
          <div className="hd">
            <h2>Pipeline facts</h2>
            <span className="lbl">{stats ? 'from the ingest stats' : 'stats unavailable'}</span>
          </div>
          <div className="bd">
            {!stats && (
              <p className="hint" style={{ marginBottom: 12 }}>
                <code>/v1/stats</code> did not answer, so these counts would be invented. Showing the
                loaded events instead.
              </p>
            )}
            <dl className="kv">
              <dt>Total events</dt>
              <dd>{(stats ? stats.total_events : events.length).toLocaleString()}</dd>
              <dt>Blocked</dt>
              <dd>{blocked.toLocaleString()}</dd>
              <dt>Malicious</dt>
              <dd>{(stats ? stats.threat_distribution.malicious : events.filter(e => e.verdict === 'malicious').length).toLocaleString()}</dd>
              <dt>Suspicious</dt>
              <dd>{(stats ? stats.threat_distribution.suspicious : events.filter(e => e.verdict === 'suspicious').length).toLocaleString()}</dd>
              <dt>Benign</dt>
              <dd>{(stats ? stats.threat_distribution.benign : events.filter(e => e.verdict === 'benign').length).toLocaleString()}</dd>
              <dt>Models seen</dt>
              <dd>{models.length ? models.join(' · ') : '—'}</dd>
              <dt>Sources</dt>
              <dd>{sources.length ? sources.join(' · ') : '—'}</dd>
              <dt>Detector</dt>
              <dd>prompt-injection-v4</dd>
            </dl>
          </div>
        </section>
      </div>
      <div className="grid2">
        <SignInPanel />
        <section className="panel">
          <div className="hd">
            <h2>Why we log it</h2>
            <span className="lbl">operator note</span>
          </div>
          <div className="bd">
            <p className="hint" style={{ lineHeight: 1.75 }}>
              The console is restricted, so a successful sign-in is appended to a server-side log:
              email, provider, role and time — no IP, no prompt content. Writes are best-effort and
              rate-limited, so treat the count as a floor rather than an audit of every attempt.
            </p>
            <p className="hint" style={{ marginTop: 10, lineHeight: 1.75 }}>
              Switch it off with <code>SIGNIN_LOG_ENABLED=false</code> on the ingest service. If you
              use this list for marketing, check what consent your jurisdiction requires.
            </p>
          </div>
        </section>
      </div>
    </section>
  );
}
