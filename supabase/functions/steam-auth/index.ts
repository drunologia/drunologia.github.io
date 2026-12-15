// Вход через Steam (OpenID 2.0) для Drunologia.
// Проверяет ответ Steam, создаёт/обновляет пользователя и выдаёт одноразовый токен входа.
import { createClient } from "npm:@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
};
const json = (b: unknown, s = 200) =>
  new Response(JSON.stringify(b), { status: s, headers: { ...cors, "Content-Type": "application/json" } });

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  try {
    const { params } = await req.json() as { params: Record<string, string> };
    if (params["openid.op_endpoint"] !== "https://steamcommunity.com/openid/login") return json({ error: "bad endpoint" }, 400);
    const m = /^https:\/\/steamcommunity\.com\/openid\/id\/(\d{17})$/.exec(params["openid.claimed_id"] || "");
    if (!m) return json({ error: "bad claimed_id" }, 400);
    const steamId = m[1];

    // Спрашиваем у самого Steam, что ответ подлинный.
    const body = new URLSearchParams({ ...params, "openid.mode": "check_authentication" });
    const check = await fetch("https://steamcommunity.com/openid/login", {
      method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body,
    }).then((r) => r.text());
    if (!/is_valid\s*:\s*true/.test(check)) return json({ error: "steam rejected" }, 401);

    // Ник и аватар из публичного профиля.
    let nick = "Steam " + steamId.slice(-4), avatar = "";
    try {
      const xml = await fetch(`https://steamcommunity.com/profiles/${steamId}/?xml=1`).then((r) => r.text());
      nick = /<steamID><!\[CDATA\[(.*?)\]\]><\/steamID>/s.exec(xml)?.[1]?.slice(0, 32) || nick;
      avatar = /<avatarMedium><!\[CDATA\[(.*?)\]\]><\/avatarMedium>/s.exec(xml)?.[1] || "";
    } catch (_) { /* профиль скрыт — оставляем ник по умолчанию */ }

    const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, {
      auth: { persistSession: false },
    });
    const email = `steam${steamId}@drunologia.app`;
    const meta = { nick, steam_id: steamId, avatar };
    const created = await admin.auth.admin.createUser({ email, email_confirm: true, user_metadata: meta });
    if (created.error && !/already|registered|exists/i.test(created.error.message)) throw created.error;
    await admin.from("profiles").update({ nick, avatar, steam_id: steamId }).eq("steam_id", steamId);

    const link = await admin.auth.admin.generateLink({ type: "magiclink", email });
    if (link.error) throw link.error;
    return json({ token_hash: link.data.properties.hashed_token });
  } catch (e) {
    return json({ error: String((e as Error).message || e) }, 500);
  }
});
