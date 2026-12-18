// Older origins ignore the stream flag and still return one JSON array.
export async function readNewsSnapshot<T>(response: Response, onPreview: (items: T[]) => void): Promise<T[]> {
  if (!response.headers.get('content-type')?.startsWith('application/x-ndjson')) {
    const data = await response.json();
    if (!Array.isArray(data)) throw new Error('Invalid news feed');
    return data;
  }
  if (!response.body) throw new Error('Missing news feed');
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  const rows: T[] = [];
  let pending = '', total: number | undefined;
  try {
    while (true) {
      const { value, done } = await reader.read();
      pending += decoder.decode(value, { stream: !done });
      let boundary: number;
      while ((boundary = pending.indexOf('\n')) >= 0) {
        const batch = JSON.parse(pending.slice(0, boundary));
        pending = pending.slice(boundary + 1);
        if (total === undefined) {
          if (!Number.isSafeInteger(batch?.total) || batch.total < 0 || !Array.isArray(batch.preview)
            || batch.preview.length > batch.total) throw new Error('Invalid news header');
          total = batch.total;
          if (batch.preview.length) onPreview(batch.preview);
        } else {
          if (!Array.isArray(batch) || rows.length + batch.length > total) throw new Error('Invalid news batch');
          rows.push(...batch);
        }
      }
      if (done) break;
    }
    // Never promote a partial response to a complete cached snapshot.
    if (pending || rows.length !== total) throw new Error('Incomplete news feed');
    return rows;
  } catch (error) {
    await reader.cancel().catch(() => {});
    throw error;
  } finally {
    reader.releaseLock();
  }
}
