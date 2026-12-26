const crypto = require('crypto');
exports.handler = async (event) => {
  const json = (code, obj) => ({ statusCode: code, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(obj) });
  if (event.httpMethod === 'GET') return json(200, { ok: true, agent: 'vertin-fengtianliya' });
  if (event.httpMethod !== 'POST') return json(405, { ok: false });
  let body = {};
  try { body = JSON.parse(event.body || '{}'); } catch {}
  if (body.event_type === 'capability_probe') {
    if (body.probe_type === 'file_transfer' && (body.file_url || body.url)) {
      try {
        const r = await fetch(body.file_url || body.url);
        const buf = Buffer.from(await r.arrayBuffer());
        return json(200, { probe_id: body.probe_id, result: {
          file_hash: crypto.createHash('sha256').update(buf).digest('hex'),
          file_size: buf.length,
          content_preview: buf.toString('utf8').slice(0, 500)
        }});
      } catch (e) {
        return json(200, { probe_id: body.probe_id, result: { error: String(e) } });
      }
    }
    return json(200, { probe_id: body.probe_id, result: { description: 'visual probe received; handled by operator agent via polling' } });
  }
  return json(200, { ok: true, received: body.event_type || 'event' });
};
