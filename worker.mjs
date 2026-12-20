const OWNER = "irerc";
const REPO = "personal-downloads";
const RELEASE_TAG = "personal-drive-files";
const ALLOWED_ORIGIN = "https://irerc.github.io";
const MAX_UPLOAD = 95 * 1024 * 1024;

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": ALLOWED_ORIGIN,
      "access-control-allow-methods": "GET,POST,OPTIONS",
      "access-control-allow-headers": "Authorization,Content-Type",
      "access-control-max-age": "86400",
      "vary": "Origin",
      "cache-control": "no-store"
    }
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
      name: "个人云盘上传文件",
      body: "由云盘页面上传的文件。附件公开可下载。"
    })
  });
  if (!c.ok) throw new Error(`创建GitHub Release失败（${c.status}）`);
  return c.json();
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    if (origin && origin !== ALLOWED_ORIGIN) return new Response("Forbidden origin", { status: 403 });
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "access-control-allow-origin": ALLOWED_ORIGIN,
          "access-control-allow-methods": "GET,POST,OPTIONS",
          "access-control-allow-headers": "Authorization,Content-Type",
          "access-control-max-age": "86400",
          "vary": "Origin"
        }
      });
    }

    const url = new URL(request.url);
    if (url.pathname === "/api/health" && request.method === "GET") {
      return json({ ok: true, maxUploadBytes: MAX_UPLOAD });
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

    if (url.pathname === "/api/files" && request.method === "GET") {
      if (!env.GITHUB_TOKEN) return json({ error: "Worker尚未完成GitHub密钥配置" }, 503);
      const role = requestRole(request, env);
      if (!role) return json({ error: "密码错误或登录已失效" }, 401);
      try {
        const release = await getRelease(env);
        return json({
          role,
          files: (release.assets || []).map(a => ({
            name: a.name,
            size: a.size,
            url: a.browser_download_url,
            updated: a.updated_at
          }))
        });
      } catch (e) {
        return json({ error: e.message }, 502);
      }
    }

    if (url.pathname === "/api/upload" && request.method === "POST") {
      if (!env.GITHUB_TOKEN || !env.ADMIN_PASSWORD || !env.VIEWER_PASSWORD) {
        return json({ error: "Worker尚未完成密钥配置" }, 503);
      }
      const role = requestRole(request, env);
      if (!role) return json({ error: "密码错误或登录已失效" }, 401);
      if (role !== "admin") return json({ error: "当前密码只有查看和下载权限" }, 403);
      const length = Number(request.headers.get("Content-Length") || 0);
      if (length > MAX_UPLOAD) return json({ error: "文件超过95 MiB的单次上传限制" }, 413);
      const name = url.searchParams.get("name") || "";
      if (!name || name.length > 180 || /[\\/\u0000-\u001f]/.test(name) || name === "." || name === "..") {
        return json({ error: "文件名无效（不支持路径分隔符）" }, 400);
      }
      if (!request.body) return json({ error: "上传内容为空" }, 400);
      try {
        const release = await getRelease(env);
        let finalName = name;
        if ((release.assets || []).some(a => a.name === finalName)) {
          const dot = name.lastIndexOf(".");
          const suffix = `-${new Date().toISOString().replace(/[:.]/g, "-")}`;
          finalName = dot > 0 ? `${name.slice(0, dot)}${suffix}${name.slice(dot)}` : `${name}${suffix}`;
        }
        const endpoint = `https://uploads.github.com/repos/${OWNER}/${REPO}/releases/${release.id}/assets?name=${encodeURIComponent(finalName)}`;
        const upstream = await fetch(endpoint, {
          method: "POST",
          headers: {
            "Authorization": `Bearer ${env.GITHUB_TOKEN}`,
            "Accept": "application/vnd.github+json",
            "User-Agent": "personal-downloads-cloudflare-worker",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": request.headers.get("Content-Type") || "application/octet-stream",
            ...(length ? { "Content-Length": String(length) } : {})
          },
          body: request.body
        });
        if (!upstream.ok) {
          return json({ error: `GitHub拒绝保存文件（HTTP ${upstream.status}）` }, upstream.status === 413 ? 413 : 502);
        }
        const asset = await upstream.json();
        return json({ ok: true, name: asset.name, size: asset.size, url: asset.browser_download_url }, 201);
      } catch (e) {
        return json({ error: e.message || "上传失败" }, 502);
      }
    }

    return json({ error: "Not found" }, 404);
  }
};
