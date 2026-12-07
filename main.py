import asyncio, json, os, time
from collections import defaultdict, deque
from datetime import timedelta

import discord
from discord.ext import commands

TOKEN = os.environ["TOKEN"]
LOG_CHANNEL_ID = 0        # channel ID for logs (0 = console only)
OWNER_ID = 1105629019795365960   # DM alerts go here
RESTORE_DELAY = 5         # seconds before restoring deleted roles/channels
MASS_LIMIT, MASS_WINDOW = 5, 60     # 5 actions in 60 seconds = attack
CLEANUP_WINDOW = 120      # undo/cleanup actions from the last 120 seconds
TIMEOUT_MINUTES = 30      # timeout for attackers (0 = disabled)
STRIKE_LIMIT, STRIKE_WINDOW = 3, 600

# ---------- saved config ----------
CFG_FILE = "config.json"
cfg = {"roles": [1576648599826337855], "bots": []}
if os.path.exists(CFG_FILE):
    cfg.update(json.load(open(CFG_FILE, encoding="utf-8")))

def save():
    json.dump(cfg, open(CFG_FILE, "w", encoding="utf-8"), indent=2)

# ---------- setup ----------
intents = discord.Intents.default()
intents.members = True
intents.message_content = True
bot = commands.Bot(command_prefix="!", intents=intents)

strikes, nuke = defaultdict(deque), defaultdict(deque)
created, banned = defaultdict(list), defaultdict(list)
A = discord.AuditLogAction
MASS_ACTIONS = {A.channel_delete, A.channel_create, A.role_delete, A.role_create,
                A.webhook_create, A.ban, A.kick}

role_snap, chan_snap, role_members, id_map = {}, {}, defaultdict(set), {}

def is_dangerous(p):
    return (p.administrator or p.manage_guild or p.manage_roles or p.ban_members
            or p.manage_webhooks or p.manage_channels)

def is_trusted(guild, user_id):
    if user_id in (guild.owner_id, bot.user.id) or user_id in cfg["bots"]:
        return True
    m = guild.get_member(user_id)
    return m is not None and any(r.id in cfg["roles"] for r in m.roles)

async def log(guild, text):
    print(text)
    ch = guild.get_channel(LOG_CHANNEL_ID) if LOG_CHANNEL_ID else None
    if ch:
        try: await ch.send(text)
        except discord.HTTPException: pass
    if OWNER_ID:
        try:
            owner = bot.get_user(OWNER_ID) or await bot.fetch_user(OWNER_ID)
            await owner.send(f"**{guild.name}**\n{text}")
        except discord.HTTPException:
            pass


def hit(store, key, limit, window):
    now, q = time.time(), store[key]
    q.append(now)
    while q and now - q[0] > window: q.popleft()
    if len(q) >= limit:
        q.clear(); return True
    return False

# ---------- snapshots ----------
def snap_role(r):
    if r.managed or r.is_default(): return
    role_snap[r.id] = dict(name=r.name, perms=r.permissions.value, color=r.colour.value,
                           hoist=r.hoist, mentionable=r.mentionable, position=r.position)

def snap_channel(c):
    if isinstance(c, discord.abc.GuildChannel) and not isinstance(c, discord.Thread):
        d = dict(type=c.type, name=c.name, position=c.position, category_id=c.category_id,
                 overwrites=[(t.id, isinstance(t, discord.Role),
                              o.pair()[0].value, o.pair()[1].value)
                             for t, o in c.overwrites.items()])
        if isinstance(c, discord.TextChannel):
            d.update(topic=c.topic, nsfw=c.nsfw, slowmode=c.slowmode_delay)
        if isinstance(c, discord.VoiceChannel):
            d.update(bitrate=c.bitrate, user_limit=c.user_limit)
        chan_snap[c.id] = d

def snapshot_guild(g):
    for r in g.roles:
        snap_role(r)
        role_members[r.id] = {m.id for m in r.members}
    for c in g.channels:
        snap_channel(c)

# ---------- restoring ----------
async def restore_role(guild, rid):
    s = role_snap.get(rid)
    if not s: return await log(guild, f"[ERROR] No snapshot for role {rid}")
    new = await guild.create_role(name=s["name"], permissions=discord.Permissions(s["perms"]),
                                  colour=discord.Colour(s["color"]), hoist=s["hoist"],
                                  mentionable=s["mentionable"], reason="Defender: restoring deleted role")
    id_map[rid] = new.id
    try: await new.edit(position=s["position"])
    except discord.HTTPException: pass
    count = 0
    for mid in list(role_members.get(rid, ())):
        m = guild.get_member(mid)
        if m:
            try:
                await m.add_roles(new, reason="Defender: restoring role members"); count += 1
            except discord.HTTPException: pass
    await log(guild, f"[RESTORED] Role {new.name} ({count} members)")

async def restore_channel(guild, cid):
    s = chan_snap.get(cid)
    if not s: return await log(guild, f"[ERROR] No snapshot for channel {cid}")
    ow = {}
    for tid, is_role, allow, deny in s["overwrites"]:
        tid = id_map.get(tid, tid)
        target = guild.get_role(tid) if is_role else guild.get_member(tid)
        if target:
            ow[target] = discord.PermissionOverwrite.from_pair(
                discord.Permissions(allow), discord.Permissions(deny))
    cat = guild.get_channel(id_map.get(s["category_id"], s["category_id"])) if s["category_id"] else None
    t, kw = s["type"], dict(overwrites=ow, reason="Defender: restoring deleted channel")
    if t in (discord.ChannelType.text, discord.ChannelType.news):
        new = await guild.create_text_channel(s["name"], category=cat, topic=s.get("topic"),
                                              nsfw=s.get("nsfw", False),
                                              slowmode_delay=s.get("slowmode", 0), **kw)
    elif t == discord.ChannelType.voice:
        new = await guild.create_voice_channel(s["name"], category=cat,
                                               bitrate=min(s["bitrate"], guild.bitrate_limit),
                                               user_limit=s["user_limit"], **kw)
    elif t == discord.ChannelType.category:
        new = await guild.create_category(s["name"], **kw)
    else:
        return await log(guild, f"[ERROR] Cannot restore channel type {t}")
    id_map[cid] = new.id
    try: await new.edit(position=s["position"])
    except discord.HTTPException: pass
    await log(guild, f"[RESTORED] Channel {new.name}")

async def later(guild, fn, obj_id):
    await asyncio.sleep(RESTORE_DELAY)
    try:
        await fn(guild, obj_id)
    except Exception as e:
        await log(guild, f"[ERROR] Restore failed: {e}")

# ---------- punishments ----------
async def strip_power(guild, user_id, why):
    m = guild.get_member(user_id)
    if m is None or is_trusted(guild, user_id): return
    roles = [r for r in m.roles if is_dangerous(r.permissions) and not r.managed
             and not r.is_default() and r < guild.me.top_role]
    if roles:
        try:
            await m.remove_roles(*roles, reason=f"Defender: {why}")
            await log(guild, f"[PUNISHED] Removed {', '.join(r.name for r in roles)} from {m} ({why})")
        except discord.Forbidden:
            await log(guild, "[ERROR] Move the bot role higher")

async def add_strike(guild, user_id, reason):
    if hit(strikes, user_id, STRIKE_LIMIT, STRIKE_WINDOW):
        await strip_power(guild, user_id, f"repeated violations: {reason}")

async def punish_mass(guild, user):
    await log(guild, f"[ALERT] Mass actions detected from {user} ({user.id})")
    now = time.time()
    # 1) delete spam created by the attacker
    for ts, kind, oid in created.pop(user.id, []):
        if now - ts > CLEANUP_WINDOW: continue
        obj = guild.get_role(oid) if kind == "role" else guild.get_channel(oid)
        if obj:
            try: await obj.delete(reason="Defender: removing spam")
            except discord.HTTPException: pass
    await log(guild, "[CLEANUP] Spam roles/channels removed")
    # 2) undo bans
    for ts, uid in banned.pop(user.id, []):
        if now - ts <= CLEANUP_WINDOW:
            try: await guild.unban(discord.Object(uid), reason="Defender: undoing mass ban")
            except discord.HTTPException: pass
    # 3) punish
    m = guild.get_member(user.id)
    if m and m.bot:
        try:
            await m.kick(reason="Defender: bot caused mass actions")
            await log(guild, f"[KICKED] Bot {m} (mass actions)")
        except discord.HTTPException: pass
        return
    await strip_power(guild, user.id, "mass actions")
    m = guild.get_member(user.id)
    if m and TIMEOUT_MINUTES:
        try:
            await m.timeout(timedelta(minutes=TIMEOUT_MINUTES), reason="Defender: mass actions")
            await log(guild, f"[TIMEOUT] {m} for {TIMEOUT_MINUTES} min")
        except discord.HTTPException:
            await log(guild, f"[WARNING] Could not timeout {m}")

# ---------- commands (trusted only) ----------
@bot.check
async def only_trusted(ctx):
    return ctx.guild is not None and is_trusted(ctx.guild, ctx.author.id)

@bot.command()
async def addtrustedrole(ctx, role_id: int):
    if role_id not in cfg["roles"]:
        cfg["roles"].append(role_id); save()
    await ctx.send(f"Trusted role added: `{role_id}`")

@bot.command()
async def addtrustedbot(ctx, bot_id: int):
    if bot_id not in cfg["bots"]:
        cfg["bots"].append(bot_id); save()
    await ctx.send(f"Trusted bot added: `{bot_id}`")

@bot.event
async def on_command_error(ctx, error):
    if isinstance(error, commands.CheckFailure): return
    if isinstance(error, (commands.BadArgument, commands.MissingRequiredArgument)):
        await ctx.send("Usage: `!addtrustedrole <id>` or `!addtrustedbot <id>`")

# ---------- snapshot upkeep ----------
@bot.event
async def on_ready():
    for g in bot.guilds: snapshot_guild(g)
    print(f"[READY] Logged in as {bot.user} (ID: {bot.user.id})")
    print(f"[READY] Protecting {len(bot.guilds)} server(s)")

@bot.event
async def on_guild_role_create(r): snap_role(r)
@bot.event
async def on_guild_role_update(b, a): snap_role(a)
@bot.event
async def on_guild_channel_create(c): snap_channel(c)
@bot.event
async def on_guild_channel_update(b, a): snap_channel(a)

@bot.event
async def on_member_update(before, after):
    g = after.guild
    for r in set(after.roles) - set(before.roles):
        role_members[r.id].add(after.id)
    for r in set(before.roles) - set(after.roles):
        if g.get_role(r.id) is not None:
            role_members[r.id].discard(after.id)

# ---------- protection ----------
@bot.event
async def on_audit_log_entry_create(entry):
    guild, user = entry.guild, entry.user
    if user is None or is_trusted(guild, user.id): return
    now = time.time()

    # restore deleted things (5 sec after deletion)
    if entry.action == A.channel_delete and entry.target:
        asyncio.create_task(later(guild, restore_channel, entry.target.id))
    elif entry.action == A.role_delete and entry.target:
        asyncio.create_task(later(guild, restore_role, entry.target.id))

    # remember what the user created / banned (for cleanup)
    if entry.action in (A.channel_create, A.role_create) and entry.target:
        kind = "role" if entry.action == A.role_create else "channel"
        created[user.id] = [x for x in created[user.id] if now - x[0] <= CLEANUP_WINDOW]
        created[user.id].append((now, kind, entry.target.id))
    elif entry.action == A.ban and entry.target:
        banned[user.id] = [x for x in banned[user.id] if now - x[0] <= CLEANUP_WINDOW]
        banned[user.id].append((now, entry.target.id))

    # single-action protections
    if entry.action == A.member_role_update:
        added = getattr(entry.after, "roles", None) or []
        target = guild.get_member(entry.target.id) if entry.target else None
        bad = [r for r in (guild.get_role(x.id) for x in added) if r and is_dangerous(r.permissions)]
        if target and bad:
            try:
                await target.remove_roles(*bad, reason="Dangerous role given by untrusted user")
                await log(guild, f"[REMOVED] {', '.join(r.name for r in bad)} from {target} (given by {user})")
            except discord.Forbidden:
                await log(guild, "[ERROR] Move the bot role higher")
            await add_strike(guild, user.id, "dangerous role given")

    elif entry.action == A.role_update:
        b, a = getattr(entry.before, "permissions", None), getattr(entry.after, "permissions", None)
        role = guild.get_role(entry.target.id) if entry.target else None
        if role and b is not None and a is not None and is_dangerous(a) and not is_dangerous(b):
            try:
                await role.edit(permissions=b, reason="Reverted dangerous permissions")
                await log(guild, f"[REVERTED] Role {role.name} (changed by {user})")
            except discord.Forbidden:
                await log(guild, "[ERROR] Move the bot role higher")
            await add_strike(guild, user.id, "dangerous role permissions")

    elif entry.action == A.bot_add:
        nb = guild.get_member(entry.target.id) if entry.target else None
        if nb and nb.id not in cfg["bots"]:
            try:
                await nb.kick(reason="Bot added by untrusted user")
                await log(guild, f"[KICKED] Bot {nb} (added by {user})")
            except discord.Forbidden:
                await log(guild, "[ERROR] Move the bot role higher")
            await add_strike(guild, user.id, "bot added")

    # mass-action protection
    if entry.action in MASS_ACTIONS and hit(nuke, user.id, MASS_LIMIT, MASS_WINDOW):
        await punish_mass(guild, user)

bot.run(TOKEN)
