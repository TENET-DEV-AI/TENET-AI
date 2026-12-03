interface HealthPanelProps {
  ingest: boolean;
  analyzer: boolean;
  /** null when the API has not reported a queue depth — the row is then hidden. */
  queueDepth: number | null;
  /**
   * Redis reachability behind ingest. `null` means "not reported", which is
   * different from "down": the console has no way to probe it directly.
   */
  storeUp?: boolean | null;
  eventsCount: number;
  blockedCount: number;
  compact?: boolean;
}

export function HealthPanel({
  ingest,
  analyzer,
  queueDepth,
  storeUp = null,
  eventsCount,
  blockedCount,
  compact = false,
}: HealthPanelProps) {
  const services: { name: string; up: boolean | null; detail: string }[] = [
    { name: 'Ingest service', up: ingest, detail: ':8000' },
    { name: 'Analyzer service', up: analyzer, detail: ':8100' },
    { name: 'Event store', up: storeUp, detail: 'redis' },
  ];

  const known = services.filter(service => service.up !== null);
  const up = known.filter(service => service.up === true).length;
  const unknown = services.length - known.length;

  const statusLabel = (up: boolean | null) => (up === null ? 'not reported' : up ? 'reachable' : 'unreachable');

  return (
    <>
      <div className="health">
        {services.map(service => (
          <div className="hrow" key={service.name}>
            <span className={`dot ${service.up === null ? 'warn' : service.up ? 'ok' : 'down'}`} />
            <span className="nm">{service.name}</span>
            <span className="rt">
              {service.detail} · {statusLabel(service.up)}
            </span>
          </div>
        ))}
        {!compact && queueDepth !== null && (
          <div className="hrow">
            <span className="dot ok" />
            <span className="nm">Queue depth</span>
            <span className="rt">{queueDepth} messages</span>
          </div>
        )}
      </div>
      <dl className="kv" style={{ marginTop: 14, paddingTop: 12, borderTop: '1px solid var(--line)' }}>
        <dt>Services up</dt>
        <dd>
          {up} of {known.length}
          {unknown > 0 ? ` · ${unknown} unknown` : ''}
        </dd>
        <dt>Events held</dt>
        <dd>{eventsCount.toLocaleString()}</dd>
        <dt>Blocked</dt>
        <dd>{blockedCount.toLocaleString()}</dd>
        <dt>Detector</dt>
        <dd>prompt-injection-v4</dd>
      </dl>
    </>
  );
}
