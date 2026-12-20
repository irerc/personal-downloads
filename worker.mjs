const OWNER = "irerc";
const REPO = "personal-downloads";
const RELEASE_TAG = "personal-drive-files";
const ALLOWED_ORIGIN = "https://irerc.github.io";
const MAX_UPLOAD = 95 * 1024 * 1024;
const CHUNK_SIZE = 1024 * 1024;
const HEADER_SIZE = 36;
const MAGIC = "PDRVENC1";
const ENCRYPTED_SUFFIX = ".pdrive1";

function corsHeaders() {
  return {
    "access-control-allow-origin": ALLOWED_ORIGIN,
    "access-control-allow-methods": "GET,POST,OPTIONS",
    "access-control-allow-headers": "Authorization,Content-Type",
    "access-control-expose-headers": "Content-Disposition,Content-Length",
    "access-control-max-age": "86400",
    "vary": "Origin",
    "cache-control": "no-store"
  };
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...corsHeaders() }
  });
}

async function gh(path, env, init = {}) {
  return fetch(`https://api.github.com${path}`, {
    ...init,
    headers: {
      "Authorization": `Bearer ${env.GITHUB_TOKEN}`,
      "Accept": "application/vnd.github+json",
      "User-Agent": "personal-downloads-cloudflare-worker",
      "X-GitHub-Api-Version": "2022-11-28",
      ...(init.headers || {})
    }
  });
}

function roleForPassword(password, env) {
  if (typeof password !== "string") return null;
  if (env.ADMIN_PASSWORD && password === env.ADMIN_PASSWORD) return "admin";
  if (env.VIEWER_PASSWORD && password === env.VIEWER_PASSWORD) return "viewer";
  return null;
}

function requestRole(request, env) {
  const header = request.headers.get("Authorization") || "";
  if (!header.startsWith("Bearer ")) return null;
  return roleForPassword(header.slice(7), env);
}

async function getRelease(env) {
  const r = await gh(`/repos/${OWNER}/${REPO}/releases/tags/${RELEASE_TAG}`, env);
  if (r.ok) return r.json();
  if (r.status !== 404) throw new Error(`GitHub读取Release失败（${r.status}）`);
  const c = await gh(`/repos/${OWNER}/${REPO}/releases`, env, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      tag_name: RELEASE_TAG,
      name: "个人云盘加密文件",
      body: "云盘页面上传的文件以AES-GCM密文保存。通过云盘登录后可自动解密。"
    })
  });
  if (!c.ok) throw new Error(`创建GitHub Release失败（${c.status}）`);
  return c.json();
}

function validMasterKey(value) {
  return typeof value === "string" && /^[0-9a-fA-F]{64}$/.test(value);
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function concat(parts, total) {
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

async function readEncryptedHeader(body) {
  const reader = body.getReader();
  const parts = [];
  let total = 0;
  while (total < HEADER_SIZE) {
    const { value, done } = await reader.read();
    if (done) { await reader.cancel(); throw new Error("加密文件头不完整"); }
    const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
    parts.push(chunk);
    total += chunk.length;
  }
  const gathered = concat(parts, total);
  const header = gathered.slice(0, HEADER_SIZE);
  const remainder = gathered.slice(HEADER_SIZE);
  const magic = new TextDecoder().decode(header.slice(0, 8));
  const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
  const chunkSize = view.getUint32(24, false);
  const plainSize = view.getBigUint64(28, false);
  if (magic !== MAGIC || chunkSize !== CHUNK_SIZE || plainSize > BigInt(MAX_UPLOAD)) {
    await reader.cancel();
    throw new Error("加密文件格式无效或超过95 MiB限制");
  }
  return {
    reader,
    header,
    remainder,
    plainSize: Number(plainSize),
    stream: new ReadableStream({
      start(controller) {
        controller.enqueue(header);
        if (remainder.length) controller.enqueue(remainder);
      },
      async pull(controller) {
        try {
          const { value, done } = await reader.read();
          if (done) controller.close(); else controller.enqueue(value);
        } catch (e) { controller.error(e); }
      },
      cancel(reason) { return reader.cancel(reason); }
    })
  };
}

function safeFilename(value) {
  return typeof value === "string" && value.length > 0 && value.length <= 190 &&
    !/[\\/\u0000-\u001f]/.test(value) && value !== "." && value !== "..";
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    if (origin && origin !== ALLOWED_ORIGIN) return new Response("Forbidden origin", { status: 403 });
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders() });

    const url = new URL(request.url);
    if (url.pathname === "/api/health" && request.method === "GET") {
      return json({ ok: true, maxUploadBytes: MAX_UPLOAD, encryptedUploads: true });
    }

    if (url.pathname === "/api/login" && request.method === "POST") {
      if (!env.ADMIN_PASSWORD || !env.VIEWER_PASSWORD) return json({ error: "Worker尚未完成密码配置" }, 503);
      const length = Number(request.headers.get("Content-Length") || 0);
      if (length > 2048) return json({ error: "请求无效" }, 413);
      try {
        const body = await request.json();
        const role = roleForPassword(body.password, env);
        if (!role) return json({ error: "密码错误" }, 401);
        return json({ ok: true, role });
      } catch {
        return json({ error: "请求无效" }, 400);
      }
    }

    if (url.pathname === "/api/encryption-key" && request.method === "GET") {
      if (!requestRole(request, env)) return json({ error: "密码错误或登录已失效" }, 401);
      if (!validMasterKey(env.FILE_ENCRYPTION_KEY)) return json({ error: "Worker尚未完成文件加密密钥配置" }, 503);
      return json({ key: env.FILE_ENCRYPTION_KEY.toLowerCase() });
    }

    if (url.pathname === "/api/files" && request.method === "GET") {
      if (!env.GITHUB_TOKEN) return json({ error: "Worker尚未完成GitHub密钥配置" }, 503);
      const role = requestRole(request, env);
      if (!role) return json({ error: "密码错误或登录已失效" }, 401);
      try {
        const release = await getRelease(env);
        return json({
          role,
          files: (release.assets || []).filter(a => a.name.endsWith(ENCRYPTED_SUFFIX)).map(a => ({
            id: String(a.id),
            name: a.name.slice(0, -ENCRYPTED_SUFFIX.length),
            size: a.size,
            updated: a.updated_at
          }))
        });
      } catch (e) {
        return json({ error: e.message }, 502);
      }
    }

    if (url.pathname === "/api/upload" && request.method === "POST") {
      if (!env.GITHUB_TOKEN || !env.ADMIN_PASSWORD || !env.VIEWER_PASSWORD || !validMasterKey(env.FILE_ENCRYPTION_KEY)) {
        return json({ error: "Worker尚未完成密钥配置" }, 503);
      }
      const role = requestRole(request, env);
      if (!role) return json({ error: "密码错误或登录已失效" }, 401);
      if (role !== "admin") return json({ error: "当前密码只有查看和下载权限" }, 403);
      const length = Number(request.headers.get("Content-Length") || 0);
      const maximumCipherSize = MAX_UPLOAD + HEADER_SIZE + 16 * Math.ceil(MAX_UPLOAD / CHUNK_SIZE);
      if (length > maximumCipherSize) return json({ error: "文件超过95 MiB的单次上传限制" }, 413);
      const name = url.searchParams.get("name") || "";
      if (!safeFilename(name) || !name.endsWith(ENCRYPTED_SUFFIX)) {
        return json({ error: "上传必须是云盘生成的加密文件" }, 400);
      }
      if (!request.body) return json({ error: "上传内容为空" }, 400);
      try {
        const encrypted = await readEncryptedHeader(request.body);
        const expectedLength = HEADER_SIZE + encrypted.plainSize + 16 * Math.ceil(encrypted.plainSize / CHUNK_SIZE);
        if (length && length !== expectedLength) {
          await encrypted.reader.cancel();
          return json({ error: "加密文件长度与文件头不匹配" }, 400);
        }
        const release = await getRelease(env);
        if ((release.assets || []).some(a => a.name === name)) {
          await encrypted.reader.cancel();
          return json({ error: "已存在同名加密文件，请先重命名后再上传" }, 409);
        }
        const endpoint = `https://uploads.github.com/repos/${OWNER}/${REPO}/releases/${release.id}/assets?name=${encodeURIComponent(name)}`;
        const upstream = await fetch(endpoint, {
          method: "POST",
          headers: {
            "Authorization": `Bearer ${env.GITHUB_TOKEN}`,
            "Accept": "application/vnd.github+json",
            "User-Agent": "personal-downloads-cloudflare-worker",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/octet-stream",
            ...(length ? { "Content-Length": String(length) } : {})
          },
          body: encrypted.stream
        });
        if (!upstream.ok) return json({ error: `GitHub拒绝保存加密文件（HTTP ${upstream.status}）` }, upstream.status === 413 ? 413 : 502);
        const asset = await upstream.json();
        return json({ ok: true, name: asset.name.slice(0, -ENCRYPTED_SUFFIX.length), size: encrypted.plainSize }, 201);
      } catch (e) {
        return json({ error: e.message || "加密文件上传失败" }, 502);
      }
    }

    if (url.pathname === "/api/download" && request.method === "GET") {
      if (!requestRole(request, env)) return json({ error: "密码错误或登录已失效" }, 401);
      const id = url.searchParams.get("id") || "";
      if (!/^\d+$/.test(id)) return json({ error: "文件编号无效" }, 400);
      try {
        const release = await getRelease(env);
        const asset = (release.assets || []).find(a => String(a.id) === id);
        if (!asset || !asset.name.endsWith(ENCRYPTED_SUFFIX)) return json({ error: "加密文件不存在" }, 404);
        const mirrorUrl = `https://gh-proxy.org/${asset.browser_download_url}`;
        const upstream = await fetch(mirrorUrl, { headers: { "User-Agent": "personal-downloads-cloudflare-worker" } });
        if (!upstream.ok || !upstream.body) return json({ error: `GH-Proxy下载失败（HTTP ${upstream.status}）` }, 502);
        const headers = new Headers(corsHeaders());
        headers.set("content-type", "application/octet-stream");
        headers.set("content-disposition", "attachment; filename=\"encrypted.pdrive1\"");
        if (asset.size) headers.set("content-length", String(asset.size));
        return new Response(upstream.body, { status: 200, headers });
      } catch (e) {
        return json({ error: e.message || "下载失败" }, 502);
      }
    }

    return json({ error: "Not found" }, 404);
  }
};
