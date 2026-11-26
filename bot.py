import asyncio
import html
import json
import logging
import os
import socket
import sys
import time
from pathlib import Path

from aiogram import Bot, Dispatcher, F
from aiogram.client.session.aiohttp import AiohttpSession
from aiogram.filters import Command
from aiogram.types import (CallbackQuery, ChatMemberUpdated, ChatPermissions, InlineKeyboardButton,
                           InlineKeyboardMarkup, Message, User)
from dotenv import load_dotenv

from spam_filter import (LINK, MENTION, NAME_AD_BAN, PHONE, SAFE_LINK_DOMAINS, CrowdTracker, NameCrowd, RepeatTracker,
                         Settings, Signal, SpamMemory, Verdict, analyze, name_key, name_score)

load_dotenv()
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
log = logging.getLogger("spambot")

TOKEN = os.getenv("BOT_TOKEN")
if not TOKEN:
    sys.exit("Не задан BOT_TOKEN. Впишите токен от @BotFather в файл .env (не в .env.example).")


def env_bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes")


def env_ids(name: str) -> set[int]:
    return {int(x) for x in os.getenv(name, "").split(",") if x.strip()}


ALLOWED_CHATS = env_ids("ALLOWED_CHAT_IDS")
WHITELIST = env_ids("WHITELIST_USER_IDS")
LOG_CHAT = int(os.environ["ADMIN_LOG_CHAT_ID"]) if os.getenv("ADMIN_LOG_CHAT_ID") else None
TRUST_AFTER = int(os.getenv("TRUST_AFTER_MESSAGES", "5"))
TRUST_MIN_HOURS = float(os.getenv("TRUST_MIN_HOURS", "24"))  # и не раньше, чем через столько часов после 1-го сообщения
NEWCOMER_MESSAGES = int(os.getenv("NEWCOMER_MESSAGES", "3"))  # пока «чистых» сообщений меньше, участник считается новичком
BAN_AFTER_STRIKES = int(os.getenv("BAN_AFTER_STRIKES", "2"))
BAN_SPAMMERS = env_bool("BAN_SPAMMERS", True)
DRY_RUN = env_bool("DRY_RUN", False)
SETTINGS = Settings(
    threshold=int(os.getenv("SPAM_THRESHOLD", "60")),
    ban_threshold=int(os.getenv("BAN_THRESHOLD", "80")),
    newcomer_threshold=int(os.getenv("NEWCOMER_THRESHOLD", "45")),
    cjk_name_points=40 if env_bool("SUSPECT_CJK_NAMES", True) else 0,
    # Ссылки на магазины и сайты о настолках не считаются «ссылкой от новичка»; свои домены через запятую.
    safe_link_domains=SAFE_LINK_DOMAINS | {d.strip().lower() for d in os.getenv("SAFE_LINK_DOMAINS", "").split(",")
                                           if d.strip()},
)
# Обучение по /spam: образцы из одного чата работают и в других чатах бота (в отчётах тексты чужих чатов не видны).
LEARN_SHARED = env_bool("LEARN_SHARED", True)
# Профиль новичка (описание «о себе» и канал в профиле): читается у Telegram, никуда не пишется и не отправляется.
PROFILE_CHECK = env_bool("PROFILE_CHECK", True)
# Ник-приманка при входе («Маришка 💘 Хочу Кекса🟢Приглашу к себе 🤎 Живу Одна»): служебное «... теперь в группе»
# удаляется. Бан только при сильных признаках: две фразы-приманки, приманка + много эмодзи, тот же шаблон ника
# у второго нового аккаунта, ник как у отмеченного /spam. Одна фраза — только удалить вход и сообщить админам.
NAME_CHECK = env_bool("NAME_CHECK", True)
NAME_BAN_SCORE = int(os.getenv("NAME_BAN_SCORE", str(NAME_AD_BAN)))
# Удалять ВСЕ служебные «... теперь в группе» и «... вышел из группы». ВЫКЛЮЧЕНО по умолчанию.
DELETE_SERVICE = env_bool("DELETE_SERVICE_MESSAGES", False)
DELETE_SERVICE_CHATS = env_ids("DELETE_SERVICE_CHATS")  # пусто = все чаты бота
FAST_JOIN_SECONDS = int(os.getenv("FAST_JOIN_SECONDS", "60"))  # контакт в сообщении так быстро после входа — подозрение
# Кнопка «Я человек» при входе. ВЫКЛЮЧЕНА по умолчанию: включать только по решению владельца чата.
JOIN_CHECK = env_bool("JOIN_CHECK", False)
JOIN_CHECK_CHATS = env_ids("JOIN_CHECK_CHATS")  # пусто = все чаты, кроме чатов со своим получателем отчётов (/setlog)
JOIN_CHECK_MINUTES = int(os.getenv("JOIN_CHECK_MINUTES", "10"))  # через столько минут кнопка убирается, админам отчёт
JOIN_CHECK_HOURS = int(os.getenv("JOIN_CHECK_HOURS", "24"))  # ограничение снимется само, даже если бот упадёт
# Второе мнение Claude. ВЫКЛЮЧЕНО по умолчанию: тексты уходят в Anthropic, нужен ключ и согласие владельца.
LLM_CHECK = env_bool("LLM_CHECK", False)
LLM_CHATS = env_ids("LLM_CHATS")  # пусто = все чаты, кроме чатов со своим получателем отчётов (/setlog)
LLM_MIN_SCORE = int(os.getenv("LLM_MIN_SCORE", "10"))
LLM_MIN_CONFIDENCE = int(os.getenv("LLM_MIN_CONFIDENCE", "80"))
LLM = None
if LLM_CHECK:
    if not os.getenv("ANTHROPIC_API_KEY"):
        log.warning("LLM_CHECK=true, но нет ANTHROPIC_API_KEY: второе мнение Claude выключено")
    else:
        from llm_check import LlmChecker

        LLM = LlmChecker(os.environ["ANTHROPIC_API_KEY"], model=os.getenv("LLM_MODEL", "claude-haiku-5-5"),
                         daily_limit=int(os.getenv("LLM_DAILY_LIMIT", "300")))

# --- Хранилище: «чистые» сообщения (доверие) и страйки (удалённый спам) по каждому участнику ---
DB_FILE = Path("data/state.json")
DB_FILE.parent.mkdir(exist_ok=True)
db: dict[str, dict[str, int]] = {"clean": {}, "strikes": {}, "log_to": {}, "first": {}}
if DB_FILE.exists():
    db.update(json.loads(DB_FILE.read_text("utf-8")))
db.setdefault("log_to", {})  # чужие чаты: кому слать отчёты (задаётся командой /setlog)
db.setdefault("first", {})  # когда участник впервые написал «чистое» сообщение (для TRUST_MIN_HOURS)


def save_db() -> None:
    DB_FILE.write_text(json.dumps(db), "utf-8")


# --- Память о спаме, отмеченном админами (/spam): отпечатки текста, файлы, контакты. Тексты не хранятся. ---
LEARN_FILE = Path("data/learned.json")


def load_memory() -> SpamMemory:
    if not LEARN_FILE.exists():
        return SpamMemory()
    try:
        return SpamMemory(json.loads(LEARN_FILE.read_text("utf-8")))
    except Exception as e:  # noqa: BLE001  испорченный файл не должен ронять бота
        log.warning("не смог прочитать %s (%s): начинаю с пустой памяти, старый файл -> .broken", LEARN_FILE, e)
        LEARN_FILE.replace(LEARN_FILE.with_suffix(".broken"))
        return SpamMemory()


MEMORY = load_memory()


def save_memory() -> None:
    tmp = LEARN_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(MEMORY.to_dict()), "utf-8")
    tmp.replace(LEARN_FILE)


# --- Журнал для оценки: каждое полученное сообщение целиком, одной строкой JSON (data/journal.jsonl).
# Удалённые админами или спамерами сообщения бот потом увидеть не может, поэтому копия пишется сразу. ---
JOURNAL_FILE = Path("data/journal.jsonl")


def journal(msg: Message, action: str, v: Verdict | None = None) -> None:
    if str(msg.chat.id) in db["log_to"]:  # чужой чат со своим получателем отчётов: тексты не копим
        return
    try:
        u = msg.from_user
        sc = msg.sender_chat
        rec = {
            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "chat": msg.chat.id,
            "msg_id": msg.message_id,
            "action": action,
            "user_id": u.id if u else None,
            "is_bot": bool(u and u.is_bot),
            "name": " ".join(p for p in (u.first_name, u.last_name) if p) if u else None,
            "username": u.username if u else None,
            "sender_chat": {"id": sc.id, "title": sc.title, "username": sc.username} if sc else None,
            "new_members": [{"id": m.id, "is_bot": m.is_bot, "name": m.full_name, "username": m.username}
                            for m in (msg.new_chat_members or [])] or None,
            "kind": msg.content_type,
            "text": (msg.text or msg.caption or "")[:4000],
            "hidden_links": hidden_links(msg) or None,
            "score": v.score if v else None,
            "reasons": v.reasons if v else None,
        }
        with JOURNAL_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except Exception as e:  # noqa: BLE001  журнал не должен ломать работу бота
        log.warning("не смог записать журнал: %s", e)


def k(chat_id: int, user_id: int) -> str:
    return f"{chat_id}:{user_id}"


def is_trusted(chat_id: int, user_id: int) -> bool:
    if user_id in WHITELIST:
        return True
    key = k(chat_id, user_id)
    if db["clean"].get(key, 0) < TRUST_AFTER:
        return False
    # Доверие не раньше чем через TRUST_MIN_HOURS после первого сообщения: спамер «Кто завтра... 5000 на руки»
    # набирал 5 чистых сообщений за 20 минут. Нет отметки — значит, доверие дано раньше или кнопкой.
    first = db["first"].get(key)
    return first is None or time.time() - first >= TRUST_MIN_HOURS * 3600


def count_clean(chat_id: int, user_id: int) -> None:
    key = k(chat_id, user_id)
    if key not in db["first"] and db["clean"].get(key, 0) < TRUST_AFTER:
        db["first"][key] = int(time.time())
    db["clean"][key] = db["clean"].get(key, 0) + 1
    if db["clean"][key] <= TRUST_AFTER or db["clean"][key] % 20 == 0:  # не пишем файл на каждое сообщение
        save_db()


def make_trusted(chat_id: int, user_id: int) -> None:
    key = k(chat_id, user_id)
    db["clean"][key] = max(db["clean"].get(key, 0), TRUST_AFTER)
    db["first"].pop(key, None)
    db["strikes"].pop(key, None)
    save_db()


# Подключение к Telegram: только IPv4 (IPv6 до api.telegram.org у некоторых провайдеров рвётся),
# при необходимости — через прокси (PROXY_URL, например socks5://127.0.0.1:1080).
_session = AiohttpSession(proxy=os.getenv("PROXY_URL") or None)
_session._connector_init["family"] = socket.AF_INET
bot = Bot(TOKEN, session=_session)
dp = Dispatcher()
GROUPS = F.chat.type.in_({"group", "supergroup"})
REPEATS = RepeatTracker()  # повторяющиеся шаблонные сообщения одного участника
CROWD = CrowdTracker()  # одинаковые тексты от разных новичков (только хэши, только в памяти)
NAME_CROWD = NameCrowd()  # один шаблон ника у разных новых аккаунтов (только хэши, только в памяти)
JOINS: dict[str, float] = {}  # "чат:участник" -> время входа (только в памяти, сутки)
BOT_USERNAME: str | None = None
_tasks: set[asyncio.Task] = set()

# --- Кэш админов (их не проверяем) ---
_admin_cache: dict[tuple[int, int], tuple[bool, float]] = {}


async def is_admin(chat_id: int, user_id: int) -> bool:
    hit = _admin_cache.get((chat_id, user_id))
    if hit and time.time() - hit[1] < 600:
        return hit[0]
    member = await bot.get_chat_member(chat_id, user_id)
    value = member.status in ("administrator", "creator")
    _admin_cache[(chat_id, user_id)] = (value, time.time())
    return value


def in_scope(chat_id: int) -> bool:
    return not ALLOWED_CHATS or chat_id in ALLOWED_CHATS


def full_name(u: User) -> str:
    return " ".join(p for p in (u.first_name, u.last_name) if p)


def name_for_check(u: User) -> str:
    return f"{full_name(u)} {u.username or ''}".strip()


# --- Скрытые ссылки: текст «нажми сюда» со ссылкой внутри и кнопки под сообщением (через инлайн-ботов).
# Видимый текст чистый, поэтому фильтр по словам их раньше не видел. ---
def hidden_links(msg: Message) -> list[str]:
    out = [e.url for e in (msg.entities or []) + (msg.caption_entities or []) if e.type == "text_link" and e.url]
    for row in getattr(msg.reply_markup, "inline_keyboard", None) or []:
        out += [b.url for b in row if b.url]
    return out


def with_links(text: str, links: list[str]) -> str:
    return f"{text}\n{' '.join(links)}" if links else text


def has_contact(text: str) -> bool:
    return bool(LINK.search(text) or MENTION.search(text) or PHONE.search(text))


def media_key(msg: Message) -> str | None:
    """id картинки, видео или файла: одинаков, когда спам-бот рассылает тот же файл. Стикеры и GIF не берём:
    популярные гифки у всех одинаковые, по ним нельзя судить."""
    if msg.photo:
        return "p:" + msg.photo[-1].file_unique_id
    if msg.video:
        return "v:" + msg.video.file_unique_id
    if msg.document:
        return "d:" + msg.document.file_unique_id
    return None


def memory_signals(text: str, media: str | None, chat_id: int, touch: bool = True) -> tuple[list[Signal], list[str]]:
    """Признаки из памяти /spam и id сработавших образцов (для кнопки «забыть образец»)."""
    sig: list[Signal] = []
    fps: list[str] = []
    m = MEMORY.match(text, media, chat_id=chat_id, shared=LEARN_SHARED, touch=touch)
    if m:
        fps.append(m.sample_id)
        if m.strong:
            sig.append(Signal(70, f"как спам, отмеченный админом (образец #{m.sample_id}, совпадение {m.similarity:.0%})",
                              evidence=True))
        elif m.kind == "media":
            sig.append(Signal(50, f"та же картинка или файл, что в отмеченном спаме (образец #{m.sample_id})"))
        else:
            sig.append(Signal(50, f"похоже на спам, отмеченный админом (образец #{m.sample_id}, "
                                  f"совпадение {m.similarity:.0%})"))
    hits = MEMORY.contact_hits(text, chat_id=chat_id, shared=LEARN_SHARED, touch=touch)
    if hits:
        sig.append(Signal(40, "контакт из отмеченного спама: " + ", ".join(c for c, _ in hits[:3])))
        fps += [s for _, s in hits if s not in fps]
    if touch and (m or hits):
        save_memory()
    return sig, fps[:3]


# --- Профиль новичка: реклама часто сидит в «о себе» или в канале профиля, а сообщение в чате чистое ---
_profiles: dict[int, tuple[float, str]] = {}


async def profile_text(user_id: int) -> str:
    hit = _profiles.get(user_id)
    if hit and time.time() - hit[0] < 3600:
        return hit[1]
    text = ""
    try:
        info = await bot.get_chat(user_id)
        pc = getattr(info, "personal_chat", None)
        parts = [getattr(info, "bio", None), pc.title if pc else None,
                 f"@{pc.username}" if pc and pc.username else None]
        text = " ".join(p for p in parts if p)
    except Exception as e:  # noqa: BLE001  профиль может быть закрыт: тогда признака просто нет
        log.info("профиль %s недоступен: %s", user_id, e)
    if len(_profiles) > 5000:
        _profiles.clear()
    _profiles[user_id] = (time.time(), text)
    return text


async def profile_signals(user_id: int, chat_id: int) -> tuple[list[Signal], list[str]]:
    if not PROFILE_CHECK:
        return [], []
    text = await profile_text(user_id)
    if not text:
        return [], []
    hits = MEMORY.contact_hits(text, chat_id=chat_id, shared=LEARN_SHARED, touch=False)
    if hits:
        return [Signal(40, "в профиле контакт из отмеченного спама: " + ", ".join(c for c, _ in hits[:3]))], \
            [s for _, s in hits][:3]
    pv = analyze(text=text, trusted=True, settings=SETTINGS)  # trusted: без надбавок за ссылку и «новичка»
    if pv.score >= 30:
        return [Signal(20, "подозрительный профиль (" + "; ".join(pv.reasons)[:120] + ")")], []
    return [], []


# --- Отчёты админам ---
def report_dest(chat_id: int) -> int | None:
    return db["log_to"].get(str(chat_id)) or LOG_CHAT  # свой получатель у чата или общий (владелец бота)


async def send_report(chat_id: int, body: str, markup: InlineKeyboardMarkup | None = None) -> None:
    dest = report_dest(chat_id)
    if not dest:
        return
    try:
        await bot.send_message(dest, body, reply_markup=markup)
    except Exception as e:  # noqa: BLE001
        log.warning("не смог написать в лог-чат (нажмите /start у бота в личке): %s", e)


def button(text: str, prefix: str, chat_id: int, target_id: int, fps: list[str] | tuple[str, ...] = ()) -> list:
    fps = list(fps)
    data = f"{prefix}:{chat_id}:{target_id}"
    while fps and len(f"{data}:{','.join(fps)}") > 64:  # у Telegram предел 64 байта на кнопку
        fps.pop()
    if fps:
        data += ":" + ",".join(fps)
        text += " и забыть образец"
    return [InlineKeyboardButton(text=text, callback_data=data)]


async def report(msg: Message, user: User, text: str, v: Verdict, action: str, unban_button: bool = False,
                 trust_button: bool = False, fps: list[str] | tuple[str, ...] = ()) -> None:
    if DRY_RUN:
        action = "DRY-RUN (ничего не сделано) " + action
    log.info("[%s] чат=%s user=%s (%s) счёт=%s :: %s | %s", action, msg.chat.title, user.id,
             full_name(user), v.score, "; ".join(v.reasons), text[:200].replace("\n", " "))
    body = (
        f"🧹 {action}\nЧат: {msg.chat.title}\n"
        f"Участник: {full_name(user)} (id {user.id}" + (f", @{user.username}" if user.username else "") + ")\n"
        f"Счёт: {v.score}\nПричины: {'; '.join(v.reasons)}\n\n{text[:500]}"
    )
    markup = None
    if unban_button and not DRY_RUN:
        markup = InlineKeyboardMarkup(inline_keyboard=[
            button("↩️ Это живой человек — разбанить", "unban", msg.chat.id, user.id, fps)])
    elif trust_button and not DRY_RUN:
        markup = InlineKeyboardMarkup(inline_keyboard=[
            button("✅ Это не спам — доверять участнику", "trust", msg.chat.id, user.id, fps)])
    await send_report(msg.chat.id, body, markup)


def parse_cb(data: str) -> tuple[int, int, list[str]]:
    parts = data.split(":")
    return int(parts[1]), int(parts[2]), [f for f in (parts[3] if len(parts) > 3 else "").split(",") if f]


def forget_samples(fps: list[str]) -> str:
    gone = [f for f in fps if MEMORY.forget(f)]
    if gone:
        save_memory()
        return " Образец спама забыт: " + ", ".join("#" + f for f in gone) + "."
    return ""


@dp.callback_query(F.data.startswith("unban:"))
async def on_unban(cb: CallbackQuery) -> None:
    chat_id, user_id, fps = parse_cb(cb.data)
    if not await is_admin(chat_id, cb.from_user.id):
        await cb.answer("Только админы чата могут разбанивать", show_alert=True)
        return
    try:
        await bot.unban_chat_member(chat_id, user_id, only_if_banned=True)
    except Exception as e:  # noqa: BLE001
        await cb.answer(f"Не получилось: {e}", show_alert=True)
        return
    make_trusted(chat_id, user_id)  # делаем участника «проверенным», чтобы бот больше его не трогал
    note = forget_samples(fps)
    await cb.answer("Разбанен. Человек может вернуться в чат по ссылке-приглашению.")
    await cb.message.edit_reply_markup(reply_markup=None)
    await cb.message.reply("✅ Разбанен и добавлен в доверенные." + note)


@dp.callback_query(F.data.startswith("trust:"))
async def on_trust(cb: CallbackQuery) -> None:
    chat_id, user_id, fps = parse_cb(cb.data)
    if not await is_admin(chat_id, cb.from_user.id):
        await cb.answer("Только админы чата могут это делать", show_alert=True)
        return
    make_trusted(chat_id, user_id)
    note = forget_samples(fps)
    await cb.answer("Готово. Бот больше не будет считать этого участника новичком.")
    await cb.message.edit_reply_markup(reply_markup=None)
    await cb.message.reply("✅ Участник добавлен в доверенные." + note)


@dp.callback_query(F.data.startswith("unch:"))
async def on_unban_channel(cb: CallbackQuery) -> None:
    chat_id, channel_id, fps = parse_cb(cb.data)
    if not await is_admin(chat_id, cb.from_user.id):
        await cb.answer("Только админы чата могут это делать", show_alert=True)
        return
    try:
        await bot.unban_chat_sender_chat(chat_id, channel_id)
    except Exception as e:  # noqa: BLE001  канал мог быть и не забанен
        log.info("разбан канала %s: %s", channel_id, e)
    note = forget_samples(fps)
    await cb.answer("Готово.")
    await cb.message.edit_reply_markup(reply_markup=None)
    await cb.message.reply("✅ Канал разбанен." + note)


async def delete_ids(chat_id: int, ids: list[int]) -> None:
    """Удаляет раннее написанные сообщения (Telegram разрешает в течение 48 часов); ошибки не страшны."""
    for i in ids:
        try:
            await bot.delete_message(chat_id, i)
        except Exception as e:  # noqa: BLE001
            log.info("не удалил прошлое сообщение %s: %s", i, e)


async def ban(chat_id: int, user_id: int) -> None:
    try:
        await bot.ban_chat_member(chat_id, user_id)
    except Exception as e:  # noqa: BLE001
        log.warning("не смог забанить (у бота есть право банить?): %s", e)


async def delete(msg: Message) -> None:
    try:
        await msg.delete()
    except Exception as e:  # noqa: BLE001
        log.warning("не смог удалить сообщение (у бота есть право удалять сообщения?): %s", e)


def learn_note(r) -> str:
    if not r.sample_id:
        return "образец не запомнен: короче 8 слов, без картинки и контактов"
    what = []
    if r.features:
        what.append(f"текст ({r.features} пар слов)")
    if r.media:
        what.append("картинка/файл")
    if r.contacts:
        what.append("контакты " + ", ".join(r.contacts))
    return f"запомнил образец #{r.sample_id}: " + ", ".join(what)


# --- /spam в ответ на сообщение: админ вручную удаляет спам и банит автора (человека или канал),
# а бот запоминает «отпечаток» этого спама и дальше режет похожие сообщения от других аккаунтов ---
@dp.message(GROUPS, Command("spam"))
async def manual_spam(msg: Message) -> None:
    anonymous_admin = bool(msg.sender_chat and msg.sender_chat.id == msg.chat.id)
    if not anonymous_admin and not await is_admin(msg.chat.id, msg.from_user.id):
        return
    target = msg.reply_to_message
    if not target:
        await msg.reply("Ответьте командой /spam на спам-сообщение: я удалю его и забаню автора.")
        return
    if target.is_automatic_forward:
        await msg.reply("Это пост вашего привязанного канала — его я не трогаю.")
        return
    if target.new_chat_members:  # /spam на «Маришка 💘 Хочу Кекса... теперь в группе»
        await manual_spam_join(msg, target)
        return

    text = target.text or target.caption or ""
    sc = target.sender_chat
    author = target.from_user
    if author and not (sc and sc.id != msg.chat.id) and await is_admin(msg.chat.id, author.id):
        await msg.reply("Это админ чата — не буду банить.")
        return
    # Не запоминаем как «контакт спамера» ник бота, админа, давшего команду, и сам чат.
    exclude = {f"@{n}" for n in (BOT_USERNAME, msg.from_user.username if msg.from_user else None,
                                  msg.chat.username) if n}
    learned = MEMORY.learn(with_links(text, hidden_links(target)), media_key(target), msg.chat.id, exclude=exclude)
    fps = [learned.sample_id] if learned.sample_id else []
    notes = ["удалено вручную админом (/spam)", learn_note(learned)]
    if author and not sc and name_key(full_name(author)):  # ник-шаблон («Имя + приманка»): запоминаем и его
        ln = MEMORY.learn_name(full_name(author), msg.chat.id, exclude=exclude)
        if ln.sample_id:
            fps.append(ln.sample_id)
            notes.append(f"запомнил шаблон ника #{ln.sample_id}")
    if fps:
        save_memory()
    verdict = Verdict(score=0, reasons=notes)
    journal(target, "вручную /spam", verdict)
    if sc and sc.id != msg.chat.id:  # сообщение «от имени канала»
        await report(msg, author, f"[канал «{sc.title}» @{sc.username or '-'}, id {sc.id}]\n{text}",
                     verdict, "вручную: удалено + БАН канала")
        if fps and not DRY_RUN:
            await send_report(msg.chat.id, f"Если канал «{sc.title}» отмечен по ошибке:", InlineKeyboardMarkup(
                inline_keyboard=[button("↩️ Разбанить канал", "unch", msg.chat.id, sc.id, fps)]))
        await delete(target)
        try:
            await bot.ban_chat_sender_chat(msg.chat.id, sc.id)
        except Exception as e:  # noqa: BLE001
            log.warning("не смог забанить канал: %s", e)
    elif author:  # человек или бот-аккаунт (спам-боты тоже баним)
        await report(msg, author, text, verdict, "вручную: удалено + БАН", unban_button=True, fps=fps)
        await delete(target)
        await ban(msg.chat.id, author.id)
    else:
        await msg.reply("Не могу определить отправителя этого сообщения.")
        return
    await delete(msg)  # саму команду тоже убираем


async def manual_spam_join(msg: Message, target: Message) -> None:
    """/spam в ответ на служебное «... теперь в группе»: бан вошедших и запоминание шаблона их ника."""
    exclude = {f"@{n}" for n in (BOT_USERNAME, msg.from_user.username if msg.from_user else None,
                                  msg.chat.username) if n}
    for m in target.new_chat_members or []:
        if m.id == MY_ID or await safe_is_admin(msg.chat.id, m.id):
            continue
        learned = MEMORY.learn_name(full_name(m), msg.chat.id, exclude=exclude)
        if learned.sample_id:
            save_memory()
        fps = [learned.sample_id] if learned.sample_id else []
        note = (f"запомнил шаблон ника #{learned.sample_id}" if learned.name
                else f"запомнил контакты из ника #{learned.sample_id}" if learned.sample_id
                else "шаблон ника не запомнен: после имени меньше трёх слов")
        verdict = Verdict(score=0, reasons=["удалено вручную админом (/spam на вход в чат)", note])
        JOIN_VERDICT[k(msg.chat.id, m.id)] = (time.time(), "ban")
        await report(msg, m, f"[вход в чат: {full_name(m)}]", verdict, "вручную: вход удалён + БАН",
                     unban_button=True, fps=fps)
        await ban(msg.chat.id, m.id)
    journal(target, "вручную /spam на вход")
    await delete(target)
    await delete(msg)


# --- /setlog в группе: админ этого чата просит присылать отчёты по нему ему в личку (а не владельцу бота) ---
@dp.message(GROUPS, Command("setlog"))
async def set_log(msg: Message) -> None:
    if msg.sender_chat and msg.sender_chat.id == msg.chat.id:
        await msg.reply("Вы пишете как анонимный админ. Отключите анонимность и повторите /setlog.")
        return
    if not msg.from_user or not await is_admin(msg.chat.id, msg.from_user.id):
        return
    try:
        await bot.send_message(msg.from_user.id, f"✅ Отчёты по чату «{msg.chat.title}» будут приходить сюда.")
    except Exception:  # noqa: BLE001
        await msg.reply("Не могу написать вам в личку. Откройте личный чат с ботом, нажмите /start и повторите /setlog.")
        return
    db["log_to"][str(msg.chat.id)] = msg.from_user.id
    save_db()
    await msg.reply("Готово: отчёты по этому чату теперь приходят вам в личные сообщения.")


# --- /spamcheck в ответ на сообщение: показать счёт (для админов, удобно для настройки) ---
@dp.message(GROUPS, Command("spamcheck"))
async def spamcheck(msg: Message) -> None:
    if not await is_admin(msg.chat.id, msg.from_user.id):
        return
    target = msg.reply_to_message
    if not target or not target.from_user:
        await msg.reply("Ответьте этой командой на сообщение, которое нужно проверить.")
        return
    u = target.from_user
    full = with_links(target.text or target.caption or "", hidden_links(target))
    trusted = is_trusted(msg.chat.id, u.id)
    signals, _ = memory_signals(full, media_key(target), msg.chat.id, touch=False)
    if not trusted:
        signals += (await profile_signals(u.id, msg.chat.id))[0]
    v = analyze(
        text=full,
        name=name_for_check(u),
        trusted=trusted,
        forwarded=target.forward_origin is not None,
        settings=SETTINGS,
        signals=signals,
    )
    verdict = "СПАМ" if v.is_spam else "не спам"
    ban_note = "\nБан сразу: да" if v.should_ban else ""
    await msg.reply(f"Счёт: {v.score} (порог {SETTINGS.threshold}) — {verdict}{ban_note}\n"
                    + ("\n".join(v.reasons) or "признаков нет"))


# --- /spammemory: сколько образцов спама бот запомнил по командам /spam ---
@dp.message(GROUPS, Command("spammemory"))
async def spam_memory(msg: Message) -> None:
    if not msg.from_user or not await is_admin(msg.chat.id, msg.from_user.id):
        return
    hits = sum(s.get("hits", 0) for s in MEMORY.samples.values())
    await msg.reply(f"Запомнено образцов спама: {len(MEMORY.samples)}, контактов спамеров: {len(MEMORY.contacts)}, "
                    f"шаблонов ников: {len(MEMORY.names)}.\n"
                    f"Срабатываний по ним: {hits}. Образцы, которые не срабатывают 90 дней, забываются сами.\n"
                    "Ошибся с /spam — нажмите «разбанить» под отчётом: образец забудется.")


# --- Сообщения «от имени канала»: так спамеры обходят проверку пользователей ---
async def check_as_channel(msg: Message) -> None:
    sc = msg.sender_chat
    if sc.id == msg.chat.id or sc.id in WHITELIST:  # анонимный админ или свой человек
        journal(msg, "пропуск: анонимный админ или белый список")
        return
    text = msg.text or msg.caption or ""
    full = with_links(text, hidden_links(msg))
    signals, fps = memory_signals(full, media_key(msg), msg.chat.id)
    v = analyze(text=full, name=sc.title or "", trusted=False, forwarded=msg.forward_origin is not None,
                settings=SETTINGS, signals=signals)
    journal(msg, "от имени канала: спам" if v.is_spam else "от имени канала: ок", v)
    if not v.is_spam:
        log.info("ок (от имени канала «%s»), счёт=%s :: %s", sc.title, v.score, text[:200].replace("\n", " "))
        return
    do_ban = BAN_SPAMMERS and v.should_ban
    action = "от имени канала: удалено + БАН канала" if do_ban else "от имени канала: удалено"
    await report(msg, msg.from_user, f"[канал «{sc.title}» @{sc.username or '-'}, id {sc.id}]\n{full}", v, action)
    if DRY_RUN:
        return
    if fps:
        await send_report(msg.chat.id, f"Если канал «{sc.title}» задет по ошибке:", InlineKeyboardMarkup(
            inline_keyboard=[button("↩️ Разбанить канал", "unch", msg.chat.id, sc.id, fps)]))
    await delete(msg)
    if do_ban:
        try:
            await bot.ban_chat_sender_chat(msg.chat.id, sc.id)
        except Exception as e:  # noqa: BLE001
            log.warning("не смог забанить канал: %s", e)


# --- Вход бот-аккаунтов: спамеры заводят в чат своих ботов. Баним любого бота, которого не привёл админ ---
MY_ID = int(TOKEN.split(":")[0])


async def safe_is_admin(chat_id: int, user_id: int) -> bool:
    try:
        return await is_admin(chat_id, user_id)
    except Exception as e:  # noqa: BLE001
        log.warning("не смог проверить права %s: %s", user_id, e)
        return False


# --- Вход людей: запоминаем время входа (для признака «контакт сразу после входа»)
# и, если включено JOIN_CHECK, просим нажать кнопку «Я человек» ---
MUTED = ChatPermissions(can_send_messages=False)
UNMUTED = ChatPermissions(**{name: True for name in ChatPermissions.model_fields})  # = снять ограничения участника
PENDING: dict[str, int] = {}  # "чат:участник" -> id сообщения с кнопкой
JOIN_VERDICT: dict[str, tuple[float, str | None]] = {}  # "чат:участник" -> (когда, решение): вход приходит дважды
JOIN_MSGS: dict[str, tuple[float, int]] = {}  # "чат:участник" -> служебное «... теперь в группе» (убрать при волне)


def _trim(store: dict, now: float, age: float) -> None:
    if len(store) > 5000:
        for old in [x for x, v in store.items() if now - v[0] > age]:
            del store[old]


def delete_service_on(chat_id: int) -> bool:
    return DELETE_SERVICE and not DRY_RUN and (not DELETE_SERVICE_CHATS or chat_id in DELETE_SERVICE_CHATS)


async def check_join_name(chat_id: int, chat_title: str | None, u: User, by_admin: bool,
                          msg_id: int | None = None) -> str | None:
    """Ник при входе. "ban" — забанен; "delete" — сомнительно: служебное сообщение о входе убрать, админам отчёт
    с кнопкой «доверять»; None — всё в порядке. Служебное сообщение удаляет вызывающий."""
    key = k(chat_id, u.id)
    now = time.time()
    if msg_id:
        _trim(JOIN_MSGS, now, 2 * 3600)
        JOIN_MSGS[key] = (now, msg_id)
    hit = JOIN_VERDICT.get(key)
    if hit and now - hit[0] < 600:
        return hit[1]
    if not NAME_CHECK or by_admin or u.id in WHITELIST or is_trusted(chat_id, u.id):
        return None
    name = full_name(u)
    pts, reasons, emoji = name_score(name, u.username)
    reasons = list(reasons)
    fps: list[str] = []
    learned = MEMORY.match_name(name, chat_id=chat_id, shared=LEARN_SHARED)
    if learned:
        fps.append(learned)
        reasons.append(f"ник как у отмеченного спамера (образец #{learned})")
    contacts = MEMORY.contact_hits(name, chat_id=chat_id, shared=LEARN_SHARED)
    if contacts:
        pts += 40
        reasons.append("контакт из отмеченного спама в имени: " + ", ".join(c for c, _ in contacts[:3]))
        fps += [sid for _, sid in contacts if sid not in fps]
    if learned or contacts:
        save_memory()
    wave = NAME_CROWD.register(u.id, chat_id, name, now)
    if wave:
        reasons.append(f"тот же шаблон ника у других новых аккаунтов за 2 ч ({len(wave)})")
    if pts > 0:  # профиль читаем только у уже подозрительных: лишний запрос к Telegram на каждого не нужен
        ps, pf = await profile_signals(u.id, chat_id)
        for sg in ps:
            pts += sg.points
            reasons.append(sg.why)
        fps += [f for f in pf if f not in fps]
    bait = pts >= 25
    if learned or (wave and (bait or emoji >= 2)) or pts >= NAME_BAN_SCORE or (bait and emoji >= 3):
        decision = "ban"
    elif bait or wave:
        decision = "delete"
    else:
        JOIN_VERDICT[key] = (now, None)
        return None
    if decision == "ban" and not BAN_SPAMMERS:
        decision = "delete"
    effective = None if DRY_RUN else decision
    _trim(JOIN_VERDICT, now, 600)
    JOIN_VERDICT[key] = (now, effective)

    who = f"{name} (id {u.id}" + (f", @{u.username}" if u.username else "") + ")"
    action = ("DRY-RUN (ничего не сделано) " if DRY_RUN else "") + (
        "ник-приманка при входе: вход удалён + БАН" if decision == "ban"
        else "ник-приманка при входе: вход удалён, без бана (сомнительно)")
    rows = []
    if not DRY_RUN:
        rows.append(button("↩️ Это живой человек — разбанить", "unban", chat_id, u.id, fps) if decision == "ban"
                    else button("✅ Это человек — доверять", "trust", chat_id, u.id, fps))
    extra = ""
    if decision == "ban" and not DRY_RUN:
        await ban(chat_id, u.id)
        earlier = []
        for uid, cid in wave:  # волна: первые аккаунты с тем же шаблоном тоже баним и убираем их «теперь в группе»
            wk = k(cid, uid)
            prev = JOIN_VERDICT.get(wk)
            if (prev and prev[1] == "ban") or is_trusted(cid, uid):
                continue
            await ban(cid, uid)
            JOIN_VERDICT[wk] = (now, "ban")
            if wk in JOIN_MSGS:
                await delete_ids(cid, [JOIN_MSGS.pop(wk)[1]])
            earlier.append((uid, cid))
        if earlier:
            extra = "\nЗаодно забанены вошедшие раньше с тем же шаблоном ника: " + ", ".join(
                f"id {uid}" for uid, _ in earlier)
            rows += [button(f"↩️ Разбанить id {uid}", "unban", cid, uid) for uid, cid in earlier[:3]]
    log.info("[%s] чат=%s user=%s (%s) счёт=%s :: %s", action, chat_title, u.id, name, pts, "; ".join(reasons))
    await send_report(chat_id, f"🧹 {action}\nЧат: {chat_title}\nУчастник: {who}\nСчёт: {pts}\n"
                               f"Причины: {'; '.join(reasons)}{extra}",
                      InlineKeyboardMarkup(inline_keyboard=rows) if rows else None)
    return effective


async def note_join(chat_id: int, chat_title: str | None, u: User, by_admin: bool) -> None:
    key = k(chat_id, u.id)
    now = time.time()
    if key in JOINS and now - JOINS[key] < 120:  # вход приходит дважды: служебным сообщением и chat_member
        return
    if len(JOINS) > 20000:
        for old in [x for x, t in JOINS.items() if now - t > 86400]:
            del JOINS[old]
    JOINS[key] = now
    if needs_join_check(chat_id, u.id, by_admin):
        await start_join_check(chat_id, chat_title, u)


def needs_join_check(chat_id: int, user_id: int, by_admin: bool) -> bool:
    """Кнопка только для по-настоящему новых: не для тех, кого привёл админ, кто уже писал в этот чат
    (вышел и вернулся) или в белом списке. И не в чужих чатах со своим получателем отчётов, если их
    не перечислить в JOIN_CHECK_CHATS."""
    if not JOIN_CHECK or DRY_RUN or by_admin or user_id in WHITELIST:
        return False
    if JOIN_CHECK_CHATS and chat_id not in JOIN_CHECK_CHATS:
        return False
    if not JOIN_CHECK_CHATS and str(chat_id) in db["log_to"]:
        return False
    return db["clean"].get(k(chat_id, user_id), 0) == 0 and not is_trusted(chat_id, user_id)


async def start_join_check(chat_id: int, chat_title: str | None, u: User) -> None:
    key = k(chat_id, u.id)
    try:
        await bot.restrict_chat_member(chat_id, u.id, permissions=MUTED,
                                       until_date=int(time.time()) + JOIN_CHECK_HOURS * 3600)
    except Exception as e:  # noqa: BLE001
        log.warning("не смог ограничить новичка (нужно право «блокировка участников»): %s", e)
        return
    name = html.escape(full_name(u)) or "участник"
    markup = InlineKeyboardMarkup(inline_keyboard=[[
        InlineKeyboardButton(text="✅ Я человек", callback_data=f"human:{chat_id}:{u.id}")]])
    try:
        sent = await bot.send_message(
            chat_id, f'<a href="tg://user?id={u.id}">{name}</a>, добро пожаловать! Нажмите кнопку ниже, '
                     f'чтобы писать в чат. Это защита от спам-ботов.', parse_mode="HTML", reply_markup=markup)
    except Exception as e:  # noqa: BLE001  без кнопки человек застрянет: сразу снимаем ограничение
        log.warning("не смог показать кнопку проверки: %s", e)
        await lift_restriction(chat_id, u.id)
        return
    PENDING[key] = sent.message_id
    task = asyncio.create_task(join_timeout(chat_id, chat_title, u))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)


async def lift_restriction(chat_id: int, user_id: int) -> bool:
    try:
        await bot.restrict_chat_member(chat_id, user_id, permissions=UNMUTED)
        return True
    except Exception as e:  # noqa: BLE001
        log.warning("не смог снять ограничение с %s: %s", user_id, e)
        return False


async def join_timeout(chat_id: int, chat_title: str | None, u: User) -> None:
    await asyncio.sleep(JOIN_CHECK_MINUTES * 60)
    mid = PENDING.pop(k(chat_id, u.id), None)
    if mid is None:
        return
    await delete_ids(chat_id, [mid])
    until = time.strftime("%d.%m %H:%M", time.localtime(JOINS.get(k(chat_id, u.id), time.time())
                                                         + JOIN_CHECK_HOURS * 3600))
    who = f"{full_name(u)} (id {u.id}" + (f", @{u.username}" if u.username else "") + ")"
    await send_report(chat_id, f"🧹 новичок не нажал «Я человек» за {JOIN_CHECK_MINUTES} мин\nЧат: {chat_title}\n"
                               f"Участник: {who}\nПисать не может до {until}, потом ограничение снимется само.",
                      InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(
                          text="🔓 Это человек — снять ограничение", callback_data=f"human:{chat_id}:{u.id}")]]))


@dp.callback_query(F.data.startswith("human:"))
async def on_human(cb: CallbackQuery) -> None:
    chat_id, user_id, _ = parse_cb(cb.data)
    self_press = cb.from_user.id == user_id
    if not self_press and not await safe_is_admin(chat_id, cb.from_user.id):
        await cb.answer("Эта кнопка для нового участника", show_alert=True)
        return
    if not await lift_restriction(chat_id, user_id):
        await cb.answer("Не получилось снять ограничение, напишите админу", show_alert=True)
        return
    mid = PENDING.pop(k(chat_id, user_id), None)
    if mid:
        await delete_ids(chat_id, [mid])
    await cb.answer("Спасибо! Теперь можно писать." if self_press else "Ограничение снято.")
    if not self_press and cb.message and cb.message.chat.id != chat_id:  # нажали в отчёте
        await cb.message.edit_reply_markup(reply_markup=None)


@dp.chat_member()
async def on_chat_member(upd: ChatMemberUpdated) -> None:
    """Вход в чат приходит и тогда, когда служебные сообщения о входе скрыты настройками группы."""
    if upd.chat.type not in ("group", "supergroup") or not in_scope(upd.chat.id):
        return
    old, new = upd.old_chat_member, upd.new_chat_member
    was_in = old.status in ("member", "administrator", "creator") or (old.status == "restricted" and old.is_member)
    now_in = new.status == "member" or (new.status == "restricted" and new.is_member)
    if was_in or not now_in or new.user.is_bot:
        return
    adder = upd.from_user
    by_admin = bool(adder and adder.id != new.user.id and await safe_is_admin(upd.chat.id, adder.id))
    if await check_join_name(upd.chat.id, upd.chat.title, new.user, by_admin) == "ban":
        return
    await note_join(upd.chat.id, upd.chat.title, new.user, by_admin)


async def handle_new_members(msg: Message) -> None:
    adder = msg.from_user
    anonymous_admin = bool(msg.sender_chat and msg.sender_chat.id == msg.chat.id)
    adder_is_admin = anonymous_admin or bool(adder and not adder.is_bot and await safe_is_admin(msg.chat.id, adder.id))
    journal(msg, "вход участников")
    banned_any = delete_service_on(msg.chat.id)  # флаг «удалять все сообщения о входе»
    for m in msg.new_chat_members or []:
        if not m.is_bot:
            verdict = await check_join_name(msg.chat.id, msg.chat.title, m, adder_is_admin, msg.message_id)
            if verdict:
                banned_any = True  # убрать «Хочу Кекса ... теперь в группе»
            if verdict != "ban":
                await note_join(msg.chat.id, msg.chat.title, m, adder_is_admin)
            continue
        if m.id == MY_ID or m.id in WHITELIST or adder_is_admin:
            continue
        if await safe_is_admin(msg.chat.id, m.id):
            continue
        v = Verdict(score=0, reasons=["бот-аккаунт зашёл или добавлен не админом"])
        do_ban = BAN_SPAMMERS
        who = f"добавил: {full_name(adder)} (id {adder.id})" if adder and adder.id != m.id else "зашёл сам"
        await report(msg, m, f"[бот @{m.username or '-'}, {who}]", v,
                     "новый бот: БАН" if do_ban else "новый бот: замечен (бан выключен)", unban_button=do_ban)
        if DRY_RUN:
            continue
        if do_ban:
            await ban(msg.chat.id, m.id)
            banned_any = True
    if banned_any:
        await delete(msg)  # убираем служебное «бот добавлен» / «... теперь в группе»


def llm_allowed(chat_id: int) -> bool:
    if LLM_CHATS:
        return chat_id in LLM_CHATS
    return str(chat_id) not in db["log_to"]  # чат со своим получателем отчётов (свой получатель отчётов) наружу не уходит


# --- Обычные и отредактированные сообщения ---
async def check(msg: Message, edited: bool) -> None:
    user = msg.from_user
    if not in_scope(msg.chat.id):
        log.info("пропуск: чат %s (%s) не в ALLOWED_CHAT_IDS", msg.chat.id, msg.chat.title)
        return
    if msg.is_automatic_forward:  # пост привязанного канала
        log.info("пропуск: автопересылка из привязанного канала")
        journal(msg, "пропуск: автопересылка из привязанного канала")
        return
    if msg.new_chat_members:
        await handle_new_members(msg)
        return
    if msg.left_chat_member:  # «... вышел из группы» или «бот удалил ...» (там снова виден ник спамера)
        journal(msg, "выход участника")
        if delete_service_on(msg.chat.id) or (msg.from_user and msg.from_user.id == MY_ID and not DRY_RUN):
            await delete(msg)
        return
    if msg.sender_chat:
        await check_as_channel(msg)
        return
    if not user or user.id in WHITELIST:
        log.info("пропуск: нет отправителя или он в белом списке (%s)", user.id if user else "?")
        journal(msg, "пропуск: нет отправителя или белый список")
        return
    if await is_admin(msg.chat.id, user.id):
        log.info("пропуск: %s — админ чата", full_name(user))
        journal(msg, "пропуск: админ чата")
        return

    text = msg.text or msg.caption or ""
    full = with_links(text, hidden_links(msg))  # текст вместе со скрытыми ссылками
    key = k(msg.chat.id, user.id)
    trusted = is_trusted(msg.chat.id, user.id)
    # Новичок: ещё нет доверия и «чистых» сообщений меньше NEWCOMER_MESSAGES. К нему строже.
    newcomer = not trusted and db["clean"].get(key, 0) < NEWCOMER_MESSAGES

    # Признаки вне ключевых слов: память /spam, рассылка с разных аккаунтов, поведение и профиль новичка.
    signals, fps = memory_signals(full, media_key(msg), msg.chat.id)
    crowd_refs: list[tuple[int, int]] = []
    if newcomer:
        if not edited:
            earlier = CROWD.register(user.id, msg.chat.id, msg.message_id, full)
            others = {uid for uid, _, _ in earlier}
            if others:
                crowd_refs = [(cid, mid) for _, cid, mid in earlier]
                strong = len(others) >= 2 and msg.forward_origin is None  # три разных аккаунта — уже рассылка
                signals.append(Signal(70 if strong else 40,
                                      f"тот же текст за последние часы писали другие новые аккаунты ({len(others)})",
                                      evidence=strong))
        joined = JOINS.get(key)
        if joined and time.time() - joined <= FAST_JOIN_SECONDS and has_contact(full):
            signals.append(Signal(20, f"контакт или ссылка через {int(time.time() - joined)} с после входа в чат"))
        ps, pf = await profile_signals(user.id, msg.chat.id)
        signals += ps
        fps += [f for f in pf if f not in fps]
        nm = MEMORY.match_name(full_name(user), chat_id=msg.chat.id, shared=LEARN_SHARED, touch=not edited)
        if nm:
            signals.append(Signal(70, f"ник как у отмеченного спамера (образец #{nm})", evidence=True))
            fps.append(nm)

    v = analyze(
        text=full,
        name=name_for_check(user),
        trusted=trusted,
        forwarded=msg.forward_origin is not None,
        settings=SETTINGS,
        newcomer=newcomer,
        signals=signals,
    )
    # Повторы по шаблону: у новичка второе похожее сообщение за час уже спам, у остальных третье. Правки не считаем.
    earlier = [] if edited else REPEATS.register(key, text, msg.message_id)
    dups = len(earlier)
    flood_ban = False
    repeat_hit = dups >= (1 if newcomer else 2)
    if repeat_hit:
        v.score += 70
        v.reasons.append(f"повтор шаблонного сообщения ({dups + 1}-е за час) +70")
        v.is_spam = True
        v.soft = False
        flood_ban = dups >= 5  # шестое похожее подряд: баним даже «проверенного»

    # Второе мнение Claude (выключено по умолчанию): только сомнительные сообщения новичков, только «можно» чаты.
    soft_label = "удалено (осторожно: новичок, счёт ниже обычного порога)"
    if (not v.is_spam and LLM and newcomer and not edited and llm_allowed(msg.chat.id)
            and len(full.strip()) >= 20 and (v.score >= LLM_MIN_SCORE or has_contact(full))):
        lv = await LLM.check(full, first_after_join=key in JOINS and db["clean"].get(key, 0) == 0)
        if lv:
            v.reasons.append(f"Claude: {'спам' if lv.spam else 'не спам'}, уверенность {lv.confidence}% ({lv.reason})")
            if lv.spam and lv.confidence >= LLM_MIN_CONFIDENCE:
                v.is_spam = v.soft = True
                soft_label = "удалено (осторожно: второе мнение Claude)"

    journal(msg, "спам" if v.is_spam else "ок", v)
    if not v.is_spam:
        log.info("ок, счёт=%s user=%s (%s) :: %s", v.score, user.id, full_name(user), text[:200].replace("\n", " "))
        if not edited and dups == 0:  # повторы не засчитываем как «чистые» сообщения для доверия
            count_clean(msg.chat.id, user.id)
        return

    if v.soft:  # осторожное удаление у новичка: удаляем и сообщаем, но без предупреждения и бана
        await report(msg, user, full, v, soft_label, trust_button=True, fps=fps)
        if not DRY_RUN:
            await delete(msg)
            for cid, mid in crowd_refs:  # и такие же сообщения других новых аккаунтов
                await delete_ids(cid, [mid])
        return

    # Бан: либо очень уверены (v.should_ban), либо это уже не первое нарушение.
    # Проверенных участников автоматически не баним никогда (кроме флуда) — только удаляем и сообщаем админам.
    strikes = db["strikes"].get(key, 0) + 1
    do_ban = BAN_SPAMMERS and (flood_ban or (not trusted and (v.should_ban or strikes >= BAN_AFTER_STRIKES)))
    if not DRY_RUN:
        db["strikes"][key] = strikes
        save_db()

    action = "удалено + БАН" if do_ban else f"удалено (предупреждение {strikes}/{BAN_AFTER_STRIKES})"
    await report(msg, user, full, v, action, unban_button=do_ban, trust_button=bool(fps), fps=fps)
    if DRY_RUN:
        return
    await delete(msg)
    if repeat_hit:  # убираем и прошлые похожие сообщения этого участника
        await delete_ids(msg.chat.id, [i for i in earlier if i])
    for cid, mid in crowd_refs:  # и такие же сообщения других новых аккаунтов
        await delete_ids(cid, [mid])
    if do_ban:
        await ban(msg.chat.id, user.id)


@dp.message(GROUPS)
async def on_message(msg: Message) -> None:
    await check(msg, edited=False)


@dp.edited_message(GROUPS)
async def on_edit(msg: Message) -> None:
    await check(msg, edited=True)


async def main() -> None:
    global BOT_USERNAME
    me = await bot.get_me()
    BOT_USERNAME = me.username
    log.info("Бот @%s запущен%s", me.username, " (DRY_RUN: только логирует)" if DRY_RUN else "")
    log.info("Память /spam: %s образцов, %s контактов. Кнопка при входе: %s. Claude: %s. Ник-приманка при входе: %s.",
             len(MEMORY.samples), len(MEMORY.contacts), "вкл" if JOIN_CHECK else "выкл", "вкл" if LLM else "выкл",
             "вкл" if NAME_CHECK else "выкл")
    log.info("Удалять все сообщения о входе и выходе: %s.",
             ("вкл: " + (", ".join(map(str, DELETE_SERVICE_CHATS)) or "все чаты")) if DELETE_SERVICE else "выкл")
    if LOG_CHAT:
        mode = "ТЕСТОВЫЙ режим: ничего не удаляю и не баню, только сообщаю, что бы сделал." if DRY_RUN else "БОЕВОЙ режим: удаляю спам и баню."
        try:
            await bot.send_message(LOG_CHAT, f"✅ Бот запущен. {mode}\nСюда будут приходить отчёты.")
        except Exception as e:  # noqa: BLE001
            log.warning("не смог написать в ADMIN_LOG_CHAT_ID (откройте бота в личке и нажмите /start): %s", e)
    await dp.start_polling(bot, allowed_updates=["message", "edited_message", "callback_query", "chat_member"])


if __name__ == "__main__":
    try:
        asyncio.run(main())
    finally:
        save_db()
