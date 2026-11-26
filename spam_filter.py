"""Детектор спама: считает «очки подозрительности» по набору признаков.

Чистая функция без сети и состояния — легко тестировать и настраивать.
"""
from __future__ import annotations

import hashlib
import re
import time
import unicodedata
from dataclasses import dataclass, field

CJK = re.compile("[぀-ヿ㐀-䶿一-鿿豈-﫿가-힯]")
# Спамеры любят «красивый» юникод: 𝓕𝓻𝓮𝓮 𝓤𝓢𝓓𝓣, ｆｕｌｌｗｉｄｔｈ, невидимые символы.
FANCY = re.compile("[\U0001D400-\U0001D7FFＡ-Ｚａ-ｚ​-‏⁠﻿]")
CYRILLIC = re.compile("[Ѐ-ӿ]")
LATIN = re.compile("[A-Za-zÀ-ɏ]")
EMOJI = re.compile("[\U0001F300-\U0001FAFF☀-➿]")

LINK = re.compile(
    r"(https?://|www\.|t\.me/|wa\.me/|\b[a-z0-9-]+\.(com|io|net|org|xyz|top|cc|vip|club|site|online|app|me)\b)",
    re.I,
)
MENTION = re.compile(r"(^|\s)@[a-z0-9_]{4,}", re.I)
ANY_MENTION = re.compile(r"@[a-z0-9_]{4,}", re.I)
AD_NAME = re.compile(r"advertis|\bpromo|\bads\b|代发|广告|客服|реклам", re.I)
PHONE = re.compile(r"\+\d[\d\s().-]{8,}\d")
# Ссылки на магазины, барахолки и сайты о настолках: люди делятся ими постоянно, спамеры почти никогда.
# Такие ссылки не дают надбавку «ссылка от новичка» (остальные признаки, в том числе память /spam, работают).
SAFE_LINK_DOMAINS = frozenset({
    "avito.ru", "ozon.ru", "wildberries.ru", "wb.ru", "market.yandex.ru", "youla.ru",
    "mosigra.ru", "hobbygames.ru", "lavkaigr.ru", "igroved.ru", "crowdgames.ru", "gaga.ru", "zvezda.org.ru",
    "tesera.ru", "boardgamegeek.com", "bgg.cc", "boardgamearena.com", "tabletopia.com",
})
HOST = re.compile(r"(?:https?://)?(?:www\.)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?=[/\s:?#,)]|$)", re.I)
MESSENGER = re.compile(r"\b(t\.me|telegram\.me|wa\.me)/", re.I)


def links_all_safe(text: str, safe: frozenset[str] | set[str] = SAFE_LINK_DOMAINS) -> bool:
    """True, если в тексте есть ссылки и все они ведут на «безопасные» сайты (магазины, сайты о настолках)."""
    if MESSENGER.search(text):
        return False
    hosts = [h.lower() for h in HOST.findall(text)]
    return bool(hosts) and all(any(h == d or h.endswith("." + d) for d in safe) for h in hosts)

# (регулярка, вес, метка). Сильные признаки — 15, слабые — 8.
KEYWORDS: list[tuple[re.Pattern, int, str]] = [
    (re.compile(p, re.I), w, label)
    for p, w, label in [
        (r"\bairdrops?\b", 15, "airdrop"),
        (r"\busdt\b", 15, "usdt"),
        (r"\bpre-?sale\b", 15, "presale"),
        (r"\bpassive income\b", 15, "passive income"),
        (r"\bguaranteed\b", 15, "guaranteed"),
        (r"\bwhats ?app\b", 15, "whatsapp"),
        (r"\b(giveaway|bonus claim|claim (your )?(reward|bonus|tokens?))\b", 15, "giveaway/claim"),
        (r"\b(dm|pm|message|contact) (me|us)\b", 15, "dm me"),
        (r"\b(join|visit) (our|my) (group|channel|community|telegram)\b", 15, "join our"),
        (r"\b(100|50|10)x\b", 15, "100x"),
        (r"\b(forex|nft|defi|staking|binance|pump)\b", 10, "crypto-term"),
        (r"\b(otc|fiat|disburs\w*|cooperation|liquidity)\b", 8, "otc/fiat"),
        (r"\b(crypto(currency)?|tokens?|bitcoin|btc|eth(ereum)?|wallet|trading|trader|"
         r"invest(ing|ment|ments|or)?|profits?|earn(ing)?s?)\b", 8, "crypto-generic"),
        # русский спам
        (r"пассивн\S* доход", 15, "пассивный доход"),
        (r"без вложени", 15, "без вложений"),
        (r"(пиши|пишите|писать)\s+(в\s+)?(лс|л\.с\.|личку|директ)", 15, "пиши в лс"),
        (r"(зарабо[тк]|подработк)", 8, "заработок"),
        (r"(инвестиц|крипт|биткоин|арбитраж)", 8, "крипта/инвестиции"),
        # ставки и «договорные матчи»
        (r"\bслива(ю|ем|ть)\b(?!\s+(коллекц|игр|настол|дубл|всех|карт|остатк|коробк))", 15, "сливаю"),
        (r"\bдоговорн(ик|як|ые\s+матч|ой\s+матч)", 15, "договорники"),
        (r"\bинсайд", 15, "инсайды"),
        (r"\bпрогруз", 15, "прогрузы"),
        (r"\b(ставк|прогноз|матч)", 8, "ставки/матчи"),
        (r"\bбесплатн", 8, "бесплатно"),
        # «подработки» со сдельной оплатой: «Кто завтра ...? 5000 на руки + обеды»
        (r"\d{3,6}\s*(руб\w*|₽|р\.?)?\s*на\s+руки", 40, "оплата «на руки»"),
        (r"\+\s*обед", 10, "«+ обеды»"),
    ]
]


# Подмена букв: спамеры пишут русские слова, подмешивая похожие знаки из других алфавитов
# («мᴀꚍчu», «πρᴏгᴩузы»). Фильтр по словам такое не узнаёт, поэтому такие слова чиним и считаем.
HOMOGLYPHS = {
    # обычная латиница -> кириллица
    **{a: b for a, b in zip("acepoxykmhtbui", "асерохукмнтвии")},
    # латинские «малые заглавные» и фонетические значки
    "ᴀ": "а", "ʙ": "в", "ᴄ": "с", "ᴇ": "е", "ʜ": "н", "ᴋ": "к", "ᴍ": "м", "ᴏ": "о", "ᴘ": "р",
    "ᴛ": "т", "ᴜ": "и", "ʏ": "у", "ᴩ": "р", "ᴦ": "г", "ᴫ": "л", "ɪ": "и",
    # греческие
    "ο": "о", "π": "п", "ρ": "р", "α": "а", "ε": "е", "κ": "к", "ν": "и", "τ": "т", "υ": "у",
    "χ": "х", "β": "в", "η": "н", "ι": "и", "μ": "м",
    # встречавшиеся в реальном спаме
    "ꚍ": "т", "ᧉ": "е",
}
WORD = re.compile(r"\w+")


# Реклама «знакомств» прямо в имени: аккаунт ничего не пишет, только заходит в группу, и служебное
# «Маришка 💘 Хочу Кекса🟢Приглашу к себе 🤎 Живу Одна 😿 теперь в группе» само работает как объявление.
# Откровенные фразы — 40 очков, приглашения — 25. Одна фраза — ещё не повод (бывают шутливые ники),
# две и больше (от 50 очков) — бан при входе.
NAME_AD_PHRASES: list[tuple[re.Pattern, int, str]] = [
    (re.compile(p, re.I), w, label)
    for p, w, label in [
        (r"\b(хочу\s*|для\s+|на\s+)(кекс|секс|интим)", 40, "«хочу кекса»"),
        (r"(секс|интим|эскорт|минет|порно|\bвирт\b|18\s*\+|onlyfans|\bxxx\b|\bnudes?\b|\bsexy?\b|\bdating\b)", 40,
         "интим"),
        (r"\bприглаш\w*\s*(к\s*себе|в\s*гости|домой)", 25, "«приглашу к себе»"),
        (r"\bживу\s*одн[аой]\b|\bодна\s*дома\b|\bодинок(ая|а)\b|\bсвободна\s*(сегодня|вечером)", 25, "«живу одна»"),
        (r"\b(хочу|ищу)\s*(мужчин|парн|спонсор|папик|любовник|ласк|страст)", 25, "«ищу мужчину»"),
        (r"\bбез\s*обязательств", 25, "«без обязательств»"),
        (r"\b(фото|видео)\s*(18|в\s*(профил|био|канал|лс|личк))", 25, "«фото в профиле»"),
        (r"\b(пиши|напиши|пишите)\s*(мне|первым|первый|в\s*(лс|личку))", 25, "«пиши мне»"),
        (r"\b(заходи|загляни|жми|смотри)\s*(в|на|ко\s*мне\s*в)?\s*(профил|био|канал|аву)", 25, "«заходи в профиль»"),
    ]
]


NAME_AD_BAN = 50  # с этого счёта имя само по себе — явный признак спамера


def name_ad(name: str) -> tuple[int, list[str]]:
    """Очки за рекламу в имени (не в тексте сообщения): фразы «хочу кекса», «приглашу к себе», «живу одна»."""
    plain = unicodedata.normalize("NFKC", name).lower().replace("ё", "е")
    folded, _ = fold_homoglyphs(plain)  # «Kекса» с латинской K -> «кекса»
    pts, hits = 0, []
    for rx, weight, label in NAME_AD_PHRASES:
        if rx.search(plain) or rx.search(folded):
            pts += weight
            hits.append(label)
    # Длинное имя, где фразы разделены эмодзи: так выглядят «имена-объявления». Само по себе ничего не значит.
    if pts and len(name) >= 30 and len(EMOJI.findall(plain)) >= 3:
        pts += 10
        hits.append("эмодзи-разделители")
    return pts, hits


def name_score(name: str, username: str | None = None) -> tuple[int, list[str], int]:
    """Ник при входе: (очки, причины, число эмодзи). Приманка-«знакомства» в имени и username, ссылка,
    @ник или телефон прямо в имени (имя видят все в «... теперь в группе»)."""
    pts, hits = name_ad(name)
    if username:  # «nadya_dating», «sexy_kate»: латиница, подчёркивания как пробелы
        upts, uhits = name_ad(username.replace("_", " "))
        new = [h for h in uhits if h not in hits]
        if new:
            pts += min(upts, 40)
            hits += [f"username: {h}" for h in new]
    plain = unicodedata.normalize("NFKC", name)
    if LINK.search(plain):
        pts += 40
        hits.append("ссылка в имени")
    elif ANY_MENTION.search(plain):
        pts += 25
        hits.append("@ник в имени")
    if PHONE.search(plain):
        pts += 25
        hits.append("телефон в имени")
    return pts, hits, len(EMOJI.findall(plain))


def name_key(name: str) -> str:
    """Шаблон ника без эмодзи, цифр и первого слова: «Маришка 💘 Хочу Кекса🟢...» и «Леночка 💚 Хочу Кекса🤎...»
    дают один ключ. Пусто, если после первого слова осталось меньше трёх слов: «Анна Иванова» — не шаблон."""
    plain = URLISH.sub(" ", unicodedata.normalize("NFKC", name)).lower().replace("ё", "е")  # @ник, ссылки — свои у всех
    folded, _ = fold_homoglyphs(plain)
    words = re.sub(r"[^\w\s]|\d|_", " ", folded).split()[1:]
    return " ".join(words) if len(words) >= 3 else ""


class NameCrowd:
    """Один шаблон ника у разных новых аккаунтов за короткое время: волна «Маришка/Леночка ... Живу Одна».
    Только хэши шаблонов, только в памяти."""

    def __init__(self, window: int = 2 * 3600, keep: int = 3000) -> None:
        self.window, self.keep = window, keep
        self._items: list[tuple[float, int, int, int]] = []  # (время, участник, чат, хэш шаблона)

    def register(self, user_id: int, chat_id: int, name: str, now: float | None = None) -> list[tuple[int, int]]:
        """Запоминает вход и возвращает [(участник, чат)] других аккаунтов с тем же шаблоном ника."""
        now = time.time() if now is None else now
        self._items = [it for it in self._items if now - it[0] < self.window][-self.keep:]
        key = name_key(name)
        if not key:
            return []
        h = _h("name:" + key)
        hits = [(uid, cid) for _, uid, cid, kh in self._items if kh == h and uid != user_id]
        self._items.append((now, user_id, chat_id, h))
        return hits


def fold_homoglyphs(text: str) -> tuple[str, int]:
    """Возвращает текст с исправленными «подменными» буквами и число слов, где кириллица смешана с чужими буквами."""
    mixed = 0

    def fix(m: re.Match) -> str:
        nonlocal mixed
        w = m.group(0)
        if not CYRILLIC.search(w) or not any(c.isalpha() and not CYRILLIC.match(c) for c in w):
            return w
        mixed += 1
        return "".join(HOMOGLYPHS.get(c, c) for c in w.lower())

    return WORD.sub(fix, text), mixed


# Повторы: спамер сыплет одно и то же по шаблону, меняя несколько слов в середине
# («Кто завтра <что-то>? 5000 на руки + обеды»). Каждое сообщение само по себе чистое, поэтому считаем повторы.
def _words(text: str) -> list[str]:
    return re.sub(r"[^\w\s]|\d|_", " ", text.lower()).split()


def similar_messages(a: str, b: str, min_words: int = 5, template_words: int = 5) -> bool:
    """Похожи, если совпадают начало и конец (суммарно не меньше template_words слов); цифры не считаются."""
    wa, wb = _words(a), _words(b)
    if len(wa) < min_words or len(wb) < min_words:
        return False
    head = 0
    for x, y in zip(wa, wb):
        if x != y:
            break
        head += 1
    tail = 0
    for x, y in zip(reversed(wa), reversed(wb)):
        if x != y:
            break
        tail += 1
    tail = min(tail, min(len(wa), len(wb)) - head)  # слова не считаем дважды
    return head + tail >= template_words


class RepeatTracker:
    """Помнит последние сообщения каждого участника за окно времени и считает, сколько раньше было похожих."""

    def __init__(self, window: int = 3600, keep: int = 20) -> None:
        self.window, self.keep = window, keep
        self._items: dict[str, list[tuple[float, str]]] = {}

    def register(self, key: str, text: str, msg_id: int | None = None, now: float | None = None) -> list[int | None]:
        """Запоминает сообщение и возвращает id похожих сообщений этого участника за окно времени (раньше)."""
        now = time.time() if now is None else now
        items = [(t, s, i) for t, s, i in self._items.get(key, []) if now - t < self.window]
        earlier = [i for _, s, i in items if similar_messages(s, text)]
        items.append((now, text, msg_id))
        self._items[key] = items[-self.keep:]
        if len(self._items) > 5000:  # не копим память: выбрасываем тех, кто давно молчит
            self._items = {k: v for k, v in self._items.items() if v and now - v[-1][0] < self.window}
        return earlier

    def count_before(self, key: str, text: str, now: float | None = None) -> int:
        return len(self.register(key, text, None, now))


# --- «Отпечатки» текстов: обучение по /spam и поиск рассылок с разных аккаунтов ---
# Храним не текст, а хэши пар соседних слов. Перед этим чиним подменные буквы, убираем цифры, ссылки
# и @контакты (у каждого аккаунта рассылки свой контакт и своя цена), обрезаем слова до 6 букв (окончания).
LEARN_MIN_WORDS = 8     # короче не запоминаем: «всем привет, кто сегодня в чате» не должно стать образцом спама
MIN_SHARED = 5          # меньше пяти совпавших пар слов — не совпадение, даже если доля большая
STRONG_MATCH = 0.8      # доля пар образца, найденных в сообщении: почти тот же текст
WEAK_MATCH = 0.55       # заметная часть того же текста (переставили или заменили несколько слов)
MAX_LEARN_CONTACTS = 4  # в образце больше контактов — это список, контакты из него не запоминаем

URLISH = re.compile(r"(https?://|www\.|t\.me/|telegram\.me/|wa\.me/)\S*|(?<![\w.])@\w+", re.I)
CONTACT_HANDLE = re.compile(r"(?:(?<![\w.])@|\bt\.me/(?:s/)?|\btelegram\.me/)([a-z][a-z0-9_]{4,31})\b", re.I)
INVITE = re.compile(r"\bt\.me/(?:\+|joinchat/)([\w-]{10,})")
TG_RESERVED = {"joinchat", "addstickers", "addemoji", "addlist", "share", "proxy", "socks", "boost", "setlanguage",
               "addtheme", "login", "confirmphone"}


def norm_words(text: str) -> list[str]:
    plain = URLISH.sub(" ", unicodedata.normalize("NFKC", text))
    folded, _ = fold_homoglyphs(plain)
    folded = folded.lower().replace("ё", "е")
    return [w[:6] for w in re.sub(r"[^\w\s]|\d|_", " ", folded).split()]


def _h(s: str) -> int:
    return int.from_bytes(hashlib.blake2b(s.encode("utf-8"), digest_size=6).digest(), "big")


def text_features(text: str) -> set[int]:
    """Хэши пар соседних слов (48 бит: помещаются в JSON и не превращаются обратно в текст напрямую)."""
    w = norm_words(text)
    return {_h(f"{a} {b}") for a, b in zip(w, w[1:])}


def extract_contacts(text: str) -> set[str]:
    """Контакты, по которым спамеру пишут: @ник, t.me/ник, приглашение t.me/+..., телефон."""
    plain = unicodedata.normalize("NFKC", text)
    out = {"@" + h.lower() for h in CONTACT_HANDLE.findall(plain) if h.lower() not in TG_RESERVED}
    out |= {"t.me/+" + c for c in INVITE.findall(plain)}
    for m in PHONE.findall(plain):
        digits = re.sub(r"\D", "", m)
        if len(digits) >= 10:
            out.add("+" + digits)
    return out


@dataclass
class Match:
    sample_id: str
    similarity: float
    kind: str  # "text" или "media"

    @property
    def strong(self) -> bool:
        return self.kind == "text" and self.similarity >= STRONG_MATCH


@dataclass
class LearnResult:
    sample_id: str | None
    words: int = 0
    features: int = 0
    contacts: list[str] = field(default_factory=list)
    media: bool = False
    name: bool = False  # запомнен шаблон ника


class SpamMemory:
    """Спам, отмеченный админами (/spam): отпечатки текста, id картинки или файла и контакты спамера.

    Хранится в data/learned.json. Тексты не хранятся: только хэши пар слов, id файла и сами контакты.
    Образец, который ни разу не сработал за ttl_days, забывается сам.
    """

    def __init__(self, data: dict | None = None, ttl_days: int = 90, max_samples: int = 1000,
                 max_contacts: int = 3000) -> None:
        data = data or {}
        self.ttl = ttl_days * 86400
        self.max_samples, self.max_contacts = max_samples, max_contacts
        self.samples: dict[str, dict] = {sid: {**s, "f": set(s.get("f", []))}
                                         for sid, s in data.get("samples", {}).items()}
        self.contacts: dict[str, dict] = dict(data.get("contacts", {}))
        self.names: dict[str, dict] = dict(data.get("names", {}))  # хэш шаблона ника -> образец

    def to_dict(self) -> dict:
        return {"samples": {sid: {**s, "f": sorted(s["f"])} for sid, s in self.samples.items()},
                "contacts": self.contacts, "names": self.names}

    def learn_name(self, name: str, chat_id: int = 0, now: float | None = None,
                   exclude: tuple[str, ...] | set[str] = ()) -> LearnResult:
        """Ник спамера (/spam на «... теперь в группе» или на его сообщение): шаблон ника без первого слова
        и контакты из имени. Хранится только хэш шаблона."""
        now = time.time() if now is None else now
        key = name_key(name)
        skip = {e.lower() for e in exclude if e}
        found = sorted(c for c in extract_contacts(name) if c.lower() not in skip)
        if not key and not found:
            return LearnResult(None)
        h = str(_h("name:" + key)) if key else None
        sid = (self.names.get(h) or {}).get("s") if h else None
        sid = sid or hashlib.blake2b(repr(("name", key, found)).encode(), digest_size=4).hexdigest()
        if h:
            self.names[h] = {"s": sid, "chat": chat_id, "t": int(now), "last": int(now)}
        for c in found:
            self.contacts[c] = {"s": sid, "chat": chat_id, "t": int(now), "last": int(now)}
        self.prune(now)
        return LearnResult(sid, contacts=found, name=bool(h))

    def match_name(self, name: str, chat_id: int | None = None, shared: bool = True, now: float | None = None,
                   touch: bool = True) -> str | None:
        """id образца, если шаблон ника совпал с ником отмеченного спамера."""
        key = name_key(name)
        item = self.names.get(str(_h("name:" + key))) if key else None
        if not item or not self._visible(item, chat_id, shared):
            return None
        if touch:
            item["last"] = int(time.time() if now is None else now)
            item["hits"] = item.get("hits", 0) + 1
        return item["s"]

    def learn(self, text: str, media: str | None = None, chat_id: int = 0, now: float | None = None,
              exclude: tuple[str, ...] | set[str] = ()) -> LearnResult:
        now = time.time() if now is None else now
        words = norm_words(text)
        feats = text_features(text) if len(words) >= LEARN_MIN_WORDS else set()
        if len(feats) <= MIN_SHARED:
            feats = set()
        skip = {e.lower() for e in exclude if e}
        found = sorted(c for c in extract_contacts(text) if c.lower() not in skip)
        if len(found) > MAX_LEARN_CONTACTS:
            found = []
        if not feats and not media and not found:
            return LearnResult(None, words=len(words))
        sid = None
        if feats:  # почти тот же текст уже есть: обновляем старый образец, а не плодим копии
            for old_id, s in self.samples.items():
                if s["f"] and len(feats & s["f"]) / len(feats | s["f"]) >= 0.8:
                    sid = old_id
                    break
        if sid is None:
            sid = hashlib.blake2b(repr((sorted(feats), media, found)).encode(), digest_size=4).hexdigest()
        s = self.samples.setdefault(sid, {"f": feats, "m": None, "c": [], "chat": chat_id, "t": int(now), "hits": 0})
        s["m"] = s.get("m") or media
        s["c"] = sorted(set(s.get("c", [])) | set(found))
        s["last"] = int(now)
        for c in found:
            self.contacts[c] = {"s": sid, "chat": chat_id, "t": int(now), "last": int(now)}
        self.prune(now)
        return LearnResult(sid, words=len(words), features=len(s["f"]), contacts=found, media=bool(media))

    def _visible(self, item: dict, chat_id: int | None, shared: bool) -> bool:
        return shared or chat_id is None or item.get("chat") == chat_id

    def match(self, text: str, media: str | None = None, chat_id: int | None = None, shared: bool = True,
              now: float | None = None, touch: bool = True) -> Match | None:
        """Самый похожий образец: почти тот же текст > тот же файл > похожий текст."""
        feats = text_features(text) if text else set()
        best, best_rank = None, 0.0
        for sid, s in self.samples.items():
            if not self._visible(s, chat_id, shared):
                continue
            cand = None
            if feats and s["f"]:
                common = len(feats & s["f"])
                sim = common / len(s["f"])
                if common >= MIN_SHARED and sim >= WEAK_MATCH:
                    cand = Match(sid, round(sim, 2), "text")
            if media and s.get("m") == media and not (cand and cand.strong):
                cand = Match(sid, 1.0, "media")
            if cand is None:
                continue
            rank = (3 if cand.strong else 2 if cand.kind == "media" else 1) + cand.similarity / 10
            if rank > best_rank:
                best, best_rank = cand, rank
        if best and touch:
            s = self.samples[best.sample_id]
            s["last"] = int(time.time() if now is None else now)
            s["hits"] = s.get("hits", 0) + 1
        return best

    def contact_hits(self, text: str, chat_id: int | None = None, shared: bool = True, now: float | None = None,
                     touch: bool = True) -> list[tuple[str, str]]:
        """Контакты из отмеченного спама, которые есть в тексте: [(контакт, id образца)]."""
        hits = []
        for c in sorted(extract_contacts(text)):
            item = self.contacts.get(c)
            if item and self._visible(item, chat_id, shared):
                hits.append((c, item["s"]))
                if touch:
                    item["last"] = int(time.time() if now is None else now)
        return hits

    def forget(self, sample_id: str) -> bool:
        found = self.samples.pop(sample_id, None) is not None
        for c in [c for c, item in self.contacts.items() if item.get("s") == sample_id]:
            del self.contacts[c]
            found = True
        for h in [h for h, item in self.names.items() if item.get("s") == sample_id]:
            del self.names[h]
            found = True
        return found

    def prune(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        self.samples = {sid: s for sid, s in self.samples.items() if now - s.get("last", s["t"]) < self.ttl}
        self.contacts = {c: i for c, i in self.contacts.items() if now - i.get("last", i["t"]) < self.ttl}
        self.names = {h: i for h, i in self.names.items() if now - i.get("last", i["t"]) < self.ttl}
        if len(self.names) > self.max_samples:
            keep = sorted(self.names, key=lambda h: self.names[h].get("last", 0))[-self.max_samples:]
            self.names = {h: self.names[h] for h in keep}
        if len(self.samples) > self.max_samples:
            keep = sorted(self.samples, key=lambda sid: self.samples[sid].get("last", 0))[-self.max_samples:]
            self.samples = {sid: self.samples[sid] for sid in keep}
        if len(self.contacts) > self.max_contacts:
            keep = sorted(self.contacts, key=lambda c: self.contacts[c].get("last", 0))[-self.max_contacts:]
            self.contacts = {c: self.contacts[c] for c in keep}


class CrowdTracker:
    """Почти одинаковые длинные тексты от РАЗНЫХ новичков за несколько часов: рассылка с пачки свежих аккаунтов.

    Держит в памяти только хэши пар слов (не тексты) и на диск ничего не пишет.
    """

    # Порог 0.8 — почти дословная копия: два живых новичка с похожим «Всем привет, подскажите, как тут всё
    # устроено...» дают около 0.7 и не должны считаться рассылкой.
    def __init__(self, window: int = 6 * 3600, keep: int = 3000, threshold: float = 0.8) -> None:
        self.window, self.keep, self.threshold = window, keep, threshold
        self._items: list[tuple[float, int, int, int, frozenset[int]]] = []

    def register(self, user_id: int, chat_id: int, msg_id: int, text: str,
                 now: float | None = None) -> list[tuple[int, int, int]]:
        """Запоминает сообщение новичка и возвращает [(user_id, chat_id, msg_id)] похожих от других аккаунтов."""
        now = time.time() if now is None else now
        self._items = [it for it in self._items if now - it[0] < self.window][-self.keep:]
        if len(norm_words(text)) < LEARN_MIN_WORDS:
            return []
        feats = text_features(text)
        if len(feats) <= MIN_SHARED:
            return []
        hits = []
        for _, uid, cid, mid, f in self._items:
            if uid == user_id:
                continue
            common = len(feats & f)
            if common >= MIN_SHARED and common / max(len(feats), len(f)) >= self.threshold:
                hits.append((uid, cid, mid))
        self._items.append((now, user_id, chat_id, msg_id, frozenset(feats)))
        return hits


@dataclass
class Signal:
    """Признак, найденный вне текста (память /spam, поведение новичка, профиль) — добавляется к счёту в analyze."""
    points: int
    why: str
    evidence: bool = False  # явный признак: вместе с высоким счётом даёт право банить сразу


@dataclass
class Settings:
    threshold: int = 60            # с этого счёта сообщение удаляется
    ban_threshold: int = 80        # с этого счёта (и при явных признаках спама) сразу бан
    newcomer_threshold: int = 45   # порог удаления для самых новых участников (мягче: без страйка и бана)
    cjk_name_points: int = 40      # иероглифы в имени: подозрение, но само по себе НЕ спам
    foreign_text_penalty: int = 15  # длинный текст без кириллицы в русскоязычном чате
    safe_link_domains: frozenset[str] = SAFE_LINK_DOMAINS  # ссылки сюда не считаются «ссылкой от новичка»


@dataclass
class Verdict:
    score: int = 0
    reasons: list[str] = field(default_factory=list)
    is_spam: bool = False          # удалить сообщение
    should_ban: bool = False       # уверены настолько, что можно банить сразу
    content_evidence: bool = False  # в самом тексте есть явные признаки спама (а не только ник/ссылка)
    soft: bool = False             # удаляем только из-за пониженного порога для новичка (без страйка и бана)


def analyze(
    text: str = "",
    name: str = "",
    trusted: bool = False,
    forwarded: bool = False,
    settings: Settings | None = None,
    newcomer: bool = False,
    signals: list[Signal] | None = None,
) -> Verdict:
    s = settings or Settings()
    v = Verdict()
    extra_evidence = False

    def add(pts: int, why: str) -> None:
        v.score += pts
        v.reasons.append(f"{why} +{pts}")

    if s.cjk_name_points and CJK.search(name):
        add(s.cjk_name_points, "иероглифы в имени")
    # Реклама прямо в имени: «@handle» вместе с иероглифами или словами advertising/promo/代发.
    if ANY_MENTION.search(name) and (CJK.search(name) or AD_NAME.search(name)):
        add(30, "реклама в имени (@контакт + иероглифы/advertising)")
    if not trusted:  # «свой» участник с шуточным ником не страдает
        npts, nhits = name_ad(name)
        if npts >= NAME_AD_BAN:  # имя, за которое банят при входе: и сообщение от него — удаление и бан
            add(max(npts, 70), f"реклама знакомств в имени ({', '.join(nhits)})")
            extra_evidence = True
        elif npts:
            add(npts, f"реклама знакомств в имени ({', '.join(nhits)})")
    cjk_text = bool(CJK.search(text))
    if cjk_text:
        add(60, "иероглифы в тексте")
    if FANCY.search(text) or FANCY.search(name):
        add(25, "«красивый» юникод / невидимые символы")

    # Для поиска ключевых слов приводим «красивый» юникод к обычному (𝓤𝓢𝓓𝓣 -> USDT).
    plain = unicodedata.normalize("NFKC", text)
    # Подмена букв: чиним слова для поиска ключевых слов; два и больше таких слова в одном сообщении подозрительны.
    folded, mixed_words = fold_homoglyphs(plain)
    if mixed_words >= 2:
        add(40, f"подмена букв в {mixed_words} словах")

    kw, hits = 0, []
    for rx, weight, label in KEYWORDS:
        if rx.search(plain) or rx.search(folded):
            kw += weight
            hits.append(label)
    if kw:
        add(min(kw, 60), f"ключевые слова ({', '.join(hits)})")

    letters = sum(ch.isalpha() for ch in plain)
    if letters >= 25 and LATIN.search(plain) and not CYRILLIC.search(plain):
        add(s.foreign_text_penalty, "длинный текст без кириллицы")

    if len(EMOJI.findall(plain)) >= 6:
        add(10, "много эмодзи")
    if PHONE.search(plain):
        add(10, "номер телефона")
    if MENTION.search(plain):
        add(10, "@упоминание")

    # Реклама ботов: «@xxx_bot @yyy_bot @zzz_bot» без единого русского слова.
    mentions = {m.lower() for m in ANY_MENTION.findall(plain)}
    bot_mentions = [m for m in mentions if m.endswith("bot")]
    mass_mentions = (
        not trusted
        and not CYRILLIC.search(plain)
        and (len(bot_mentions) >= 3 or len(mentions) >= 5)
    )
    if mass_mentions:
        add(50, "массовые @упоминания ботов/аккаунтов")

    for sg in signals or []:  # признаки вне текста: память /spam, рассылка с разных аккаунтов, поведение, профиль
        add(sg.points, sg.why)
        extra_evidence = extra_evidence or sg.evidence

    if not trusted:
        if LINK.search(plain) and not links_all_safe(plain, s.safe_link_domains):
            add(25, "ссылка от новичка")
        if forwarded:
            add(20, "пересылка от новичка")
        if v.score > 0:
            add(10, "новичок")

    # Явные признаки именно в тексте: минимум два сильных крипто-слова или иероглифы в тексте.
    # Или явный внешний признак: почти тот же текст, что админ отметил /spam, или одна рассылка с трёх аккаунтов.
    v.content_evidence = kw >= 30 or cjk_text or mass_mentions or extra_evidence
    # Самые новые участники (ещё нет доверия): порог ниже, но такое удаление «мягкое», без страйка и бана.
    limit = min(s.threshold, s.newcomer_threshold) if (newcomer and not trusted) else s.threshold
    v.is_spam = v.score >= limit
    v.soft = v.is_spam and v.score < s.threshold
    # Бан сразу — только для не-проверенных, при высоком счёте И явных признаках в тексте.
    v.should_ban = v.is_spam and not trusted and v.score >= s.ban_threshold and v.content_evidence
    return v
