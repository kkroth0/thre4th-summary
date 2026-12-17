// Independent network path for the VPS when its connection to Microsoft stalls.
// Only public MSRC documents are allowed. Stream them without parsing at the edge.
export async function onRequestGet({ params }) {
  const key = params.key;
  const month = /^20\d\d-(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$/.test(key);
  if (key !== 'months' && !month) return new Response(null, { status: 400 });
  const path = month ? 'cvrf/' + key : 'updates';
  let upstream;
  try {
    upstream = await fetch('https://api.msrc.microsoft.com/cvrf/v3.0/' + path, {
      headers: { Accept: 'application/json' },
      redirect: 'manual',
      cf: { cacheEverything: true, cacheTtlByStatus: { '200': 300, '201-599': -1 } }
    });
  } catch {
    return new Response(null, { status: 502, headers: { 'Cache-Control': 'no-store' } });
  }
  if (upstream.status !== 200 || !/^application\/json\b/i.test(upstream.headers.get('content-type') || '')) {
    return new Response(null, {
      status: [404, 429].includes(upstream.status) ? upstream.status : 502,
      headers: { 'Cache-Control': 'no-store' }
    });
  }
  return new Response(upstream.body, {
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'public, max-age=300',
      'X-Content-Type-Options': 'nosniff'
    }
  });
}
