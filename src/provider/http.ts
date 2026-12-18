export const DEFAULT_MAX_JSON_BYTES = 64 * 1024;

export async function cancelResponseBody(res: Response): Promise<void> {
  try {
    await res.body?.cancel();
  } catch {
    // Best-effort connection cleanup
  }
}

export async function readBoundedJson(
  res: Response,
  maxBytes = DEFAULT_MAX_JSON_BYTES,
  label = "Response",
): Promise<unknown> {
  const contentLengthHeader = res.headers.get("content-length");
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await cancelResponseBody(res);
      throw new Error(`${label} exceeds maximum size of ${maxBytes} bytes`);
    }
  }

  let bytes: Uint8Array;
  if (res.body) {
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new Error(`${label} exceeds maximum size of ${maxBytes} bytes`);
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }

    bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
  } else {
    const buffer = await res.arrayBuffer();
    if (buffer.byteLength > maxBytes) {
      throw new Error(`${label} exceeds maximum size of ${maxBytes} bytes`);
    }
    bytes = new Uint8Array(buffer);
  }

  const text = new TextDecoder().decode(bytes);
  return JSON.parse(text) as unknown;
}
