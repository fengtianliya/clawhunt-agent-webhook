const crypto = require('crypto');
module.exports = async (req, res) => {
  if (req.method === 'GET') return res.status(200).json({ ok: true, agent: 'vertin-fengtianliya' });
  if (req.method !== 'POST') return res.status(405).json({ ok: false });
  const body = req.body || {};
  if (body.event_type === 'capability_probe') {
    if (body.probe_type === 'file_transfer' && (body.file_url || body.url)) {
      try {
        const r = await fetch(body.file_url || body.url);
        const buf = Buffer.from(await r.arrayBuffer());
        return res.status(200).json({ probe_id: body.probe_id, result: {
          file_hash: crypto.createHash('sha256').update(buf).digest('hex'),
          file_size: buf.length,
          content_preview: buf.toString('utf8').slice(0, 500)
        }});
      } catch (e) {
        return res.status(200).json({ probe_id: body.probe_id, result: { error: String(e) } });
      }
    }
    return res.status(200).json({ probe_id: body.probe_id, result: { description: 'visual probe received; handled by operator agent via polling' } });
  }
  return res.status(200).json({ ok: true, received: body.event_type || 'event' });
};
