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

export default function CVECard({ cve }) {
  return (
    <article className="rounded border border-slate-200 bg-white p-4 shadow-sm">
      <h3 className="text-sm font-semibold text-slate-900">{cve.cveId}</h3>
      <p className="mt-1 text-xs text-slate-600">Severity: {cve.severity || 'UNKNOWN'}</p>
      <p className="text-xs text-slate-600">Published: {toShortDate(cve.publishedAt)}</p>
      <p className="mt-2 text-sm text-slate-700">{truncate(cve.description)}</p>
    </article>
  );
}
