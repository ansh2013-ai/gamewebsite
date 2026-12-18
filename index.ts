import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient, type User } from "npm:@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });
const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json({ error: "Method not allowed." }, 405);
  try {
    const payload = await req.json();
    const { action } = payload;
    const url = Deno.env.get("SUPABASE_URL");
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    if (!url || !serviceKey) throw new Error("Server configuration is missing.");
    const db = createClient(url, serviceKey, { auth: { persistSession: false } });

    const checkBlocked = async (email: string) => {
      const { data, error } = await db.from("_blocked_emails").select("email").eq("email", email).maybeSingle();
      if (error) throw error;
      return Boolean(data);
    };
    const requestedEmail = typeof payload.email === "string" ? payload.email.trim().toLowerCase() : "";
    if (action === "precheck") {
      if (!emailPattern.test(requestedEmail)) return json({ error: "Enter a valid email." }, 400);
      if (await checkBlocked(requestedEmail)) return json({ error: "This email is blocked from Campfire.", blocked: true }, 403);
      return json({ allowed: true });
    }

    const bearer = req.headers.get("authorization")?.replace(/^Bearer\s+/i, "") || "";
    if (!bearer) return json({ error: "Verify your email before continuing." }, 401);
    const { data: authData, error: authError } = await db.auth.getUser(bearer);
    const user = authData.user as User | null;
    if (authError || !user?.id || !user.email || !(user.email_confirmed_at || user.confirmed_at)) {
      return json({ error: "Verify your email before continuing." }, 401);
    }
    const email = user.email.trim().toLowerCase();
    if (requestedEmail && requestedEmail !== email) return json({ error: "The verified email does not match this account." }, 403);
    if (await checkBlocked(email)) return json({ error: "This email is blocked from Campfire.", blocked: true }, 403);

    if (action === "signin") {
      const name = typeof payload.name === "string" ? payload.name.trim() : "";
      if (!name || name.length > 24) return json({ error: "Choose a game name between 1 and 24 characters." }, 400);
      const { error } = await db.from("viwer_comed").upsert(
        { email, name, auth_user_id: user.id },
        { onConflict: "email" },
      );
      if (error) throw error;
      return json({ signedIn: true, authUserId: user.id });
    }

    const { data: member, error: memberError } = await db.from("viwer_comed")
      .select("name")
      .eq("auth_user_id", user.id)
      .maybeSingle();
    if (memberError) throw memberError;
    if (!member) return json({ error: "Finish signing in with your game name first." }, 403);

    if (action === "check") return json({ allowed: true });
    if (action === "message") {
      const body = typeof payload.body === "string" ? payload.body.trim() : "";
      if (!body || body.length > 500) return json({ error: "Messages must be between 1 and 500 characters." }, 400);
      const { data, error } = await db.from("messages")
        .insert({ author_name: member.name, body, user_id: user.id })
        .select("id")
        .single();
      if (error) throw error;
      return json({ sent: true, messageId: data.id });
    }
    if (action === "my-messages") {
      const { data, error } = await db.from("messages").select("id").eq("user_id", user.id).order("created_at", { ascending: false }).limit(1000);
      if (error) throw error;
      return json({ ids: (data || []).map((row) => row.id) });
    }
    if (action === "delete-message") {
      const id = typeof payload.messageId === "string" ? payload.messageId : "";
      if (!/^[0-9a-f-]{36}$/i.test(id)) return json({ error: "Invalid message." }, 400);
      const { data, error: findError } = await db.from("messages").select("id").eq("id", id).eq("user_id", user.id).maybeSingle();
      if (findError) throw findError;
      if (!data) return json({ error: "You can delete only your own messages." }, 403);
      const { error } = await db.from("messages").delete().eq("id", id).eq("user_id", user.id);
      if (error) throw error;
      return json({ deleted: true });
    }
    return json({ error: "Unknown member action." }, 400);
  } catch (error) {
    console.error("member-access failed", error);
    return json({ error: "Could not finish this request. Please try again." }, 500);
  }
});
