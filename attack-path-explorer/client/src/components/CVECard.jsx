function toShortDate(dateString) {
  if (!dateString) {
    return 'Unknown date';
  }

  const date = new Date(dateString);
  if (Number.isNaN(date.getTime())) {
    return 'Unknown date';
  }

  return date.toLocaleDateString();
}

function truncate(text, length = 180) {
  if (!text) {
    return 'No description available';
  }

  return text.length > length ? `${text.slice(0, length)}...` : text;
}

function severityStyle(severity) {
  const value = (severity || 'UNKNOWN').toUpperCase();

  if (value === 'CRITICAL') {
    return 'bg-rose-500/20 text-rose-200 border border-rose-400/45';
  }

  if (value === 'HIGH') {
    return 'bg-orange-500/20 text-orange-200 border border-orange-400/45';
  }

  if (value === 'MEDIUM') {
    return 'bg-amber-500/20 text-amber-200 border border-amber-400/45';
  }

  if (value === 'LOW') {
    return 'bg-emerald-500/20 text-emerald-200 border border-emerald-400/45';
  }

  return 'bg-slate-500/20 text-slate-200 border border-slate-400/45';
}

export default function CVECard({ cve }) {
  const severity = (cve.severity || 'UNKNOWN').toUpperCase();

  return (
    <article className="panel-muted p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="mono text-sm font-medium tracking-wide text-slate-100">{cve.cveId}</h3>
        <span className={`rounded-full px-2.5 py-1 text-xs font-medium ${severityStyle(severity)}`}>
          {severity}
        </span>
      </div>
      <p className="mt-2 text-xs text-slate-400">Published: {toShortDate(cve.publishedAt)}</p>
      <p className="mt-3 text-sm leading-6 text-slate-200">{truncate(cve.description)}</p>
    </article>
  );
}
