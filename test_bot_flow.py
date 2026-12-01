"""Проверка проводки в bot.py без Telegram: вызовы Telegram подменены, состояние во временной папке.

Ни один тест не ходит в сеть: все вызовы bot.bot.* заменены заглушками, Claude — фальшивым клиентом.
"""
import asyncio
import json
import os
import socket
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import aiohttp

NET_ATTEMPTS = []


def _no_dns(*args, **kwargs):
    NET_ATTEMPTS.append(("dns", args[:1]))
    raise OSError("тест попытался выйти в сеть")


async def _no_http(self, method, url, *args, **kwargs):
    NET_ATTEMPTS.append(("http", method, str(url)[:60]))
    raise aiohttp.ClientConnectionError("тест попытался выйти в сеть")


# Ни Telegram, ни Anthropic: любая попытка будет записана и уронит тест в tearDown.
socket.getaddrinfo = _no_dns
aiohttp.ClientSession._request = _no_http

_tmp = tempfile.mkdtemp()
os.chdir(_tmp)
os.environ["BOT_TOKEN"] = "123456:ABCdef"
os.environ["ADMIN_LOG_CHAT_ID"] = "999"
os.environ["DRY_RUN"] = "false"

import bot  # noqa: E402
from aiogram.methods import GetMe  # noqa: E402
from aiogram.types import ChatMemberRestricted, ChatMemberUpdated, Message  # noqa: E402
from llm_check import LlmChecker  # noqa: E402

FLAGS_AT_START = {"JOIN_CHECK": bot.JOIN_CHECK, "LLM_CHECK": bot.LLM_CHECK, "LLM": bot.LLM,
                  "DELETE_SERVICE": bot.DELETE_SERVICE}  # до подмен в тестах

JOB = [
    "Кто завтра несколько часов будет собирать бумажные пакеты? 5000 на руки + обеды",
    "Кто завтра пару часов будет упаковывать ароматические саше? 5000 на руки + обеды",
    "Кто завтра займётся подготовкой реквизита для фотосессии? Часы обсудим. 6000 на руки + обеды",
]
# Спам без единого ключевого слова: фильтр по словам даёт ему 0 очков.
STEALTH = ("Добрый вечер всем! Ищу ответственных людей для простой работы из дома, пару часов в день, "
           "всё расскажу подробнее в личных сообщениях")
ADMIN = 1
CHAT = -100


def make(msg_id, text, uid=77, chat=CHAT, first="Aditya", last="Sharma", reply=None, **extra):
    data = {
        "message_id": msg_id, "date": 1, "chat": {"id": chat, "type": "supergroup", "title": "Чат"},
        "from": {"id": uid, "is_bot": False, "first_name": first, "last_name": last}, "text": text, **extra,
    }
    if reply is not None:
        data["reply_to_message"] = reply
    return Message.model_validate(data)


def raw(msg_id, text, uid=77, chat=CHAT):
    return {"message_id": msg_id, "date": 1, "chat": {"id": chat, "type": "supergroup", "title": "Чат"},
            "from": {"id": uid, "is_bot": False, "first_name": "Spam", "last_name": "Er"}, "text": text}


class BotFlowTest(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.sent_bodies = []
        self.callback_edits = []
        self.delete_ok = self.ban_ok = self.unban_ok = self.restrict_ok = self.send_ok = True
        self.admins = {ADMIN}
        bot.db["clean"].clear()
        bot.db["strikes"].clear()
        bot.db["first"].clear()
        bot.db["log_to"].clear()
        bot.REPEATS._items.clear()
        bot.CROWD._items.clear()
        bot.MEMORY.samples.clear()
        bot.MEMORY.contacts.clear()
        bot.MEMORY.names.clear()
        bot.JOINS.clear()
        bot.PENDING.clear()
        bot.JOIN_VERDICT.clear()
        bot.JOIN_MSGS.clear()
        bot.NAME_CROWD._items.clear()
        bot._profiles.clear()
        bot.LLM = None
        bot.JOIN_CHECK = False

        async def fake_admin(chat, user):
            return user in self.admins

        async def fake_send(chat, text, **kw):
            self.calls.append(("send", chat, text.splitlines()[0]))
            self.sent_bodies.append(text)
            self.last_report = text
            self.last_markup = kw.get("reply_markup")
            return make(5000, text, chat=chat) if self.send_ok else False

        async def fake_delete_message(chat, mid):
            self.calls.append(("delete_id", mid))
            return self.delete_ok

        async def fake_ban(chat, user):
            self.calls.append(("ban", user))
            return self.ban_ok

        async def fake_unban(chat, user, **kw):
            self.calls.append(("unban", user))
            return self.unban_ok

        async def fake_restrict(chat, user, permissions, **kw):
            self.calls.append(("restrict", user, permissions.can_send_messages))
            return self.restrict_ok

        async def fake_get_chat(chat_id):
            return SimpleNamespace(bio=self.bio.get(chat_id), personal_chat=None)

        async def fake_msg_delete(msg):
            self.calls.append(("delete", msg.message_id))
            return self.delete_ok

        async def fake_msg_reply(msg, text, **kw):
            self.calls.append(("reply", msg.message_id, text))
            return make(5001, text, chat=msg.chat.id)

        self.bio = {}
        bot.is_admin = fake_admin
        bot.bot.send_message = fake_send
        bot.bot.delete_message = fake_delete_message
        bot.bot.ban_chat_member = fake_ban
        bot.bot.unban_chat_member = fake_unban
        bot.bot.restrict_chat_member = fake_restrict
        bot.bot.get_chat = fake_get_chat
        Message.delete = fake_msg_delete
        Message.reply = fake_msg_reply

    def tearDown(self):
        self.assertEqual(NET_ATTEMPTS, [], "тест ходил в сеть")

    def run_flow(self, messages, uid=77, chat=CHAT):
        for mid, text in messages:
            asyncio.run(bot.check(make(mid, text, uid=uid, chat=chat), edited=False))

    def kinds(self):
        return [c[0] for c in self.calls]

    def spam_command(self, target_mid, text, author=77, chat=CHAT):
        """Админ отвечает /spam на сообщение."""
        cmd = make(9000 + target_mid, "/spam", uid=ADMIN, chat=chat, first="Админ", last="",
                   reply=raw(target_mid, text, uid=author, chat=chat))
        asyncio.run(bot.manual_spam(cmd))

    def press(self, data, who=ADMIN, markup=None):
        answers = []

        async def answer(text=None, **kw):
            answers.append(text)
            return True

        async def noop(*a, **kw):
            return True

        async def edit_reply_markup(*, reply_markup):
            self.callback_edits.append(reply_markup)
            return True

        cb = SimpleNamespace(data=data, from_user=SimpleNamespace(id=who), answer=answer,
                             message=SimpleNamespace(chat=SimpleNamespace(id=999),
                                                     edit_reply_markup=edit_reply_markup, reply=noop,
                                                     reply_markup=markup))
        handler = {"unban": bot.on_unban, "trust": bot.on_trust, "human": bot.on_human,
                   "unch": bot.on_unban_channel, "forget": bot.on_forget}[data.split(":")[0]]
        asyncio.run(handler(cb))
        return answers

    # --- прежнее поведение ---
    def test_job_spam_from_newcomer_is_deleted_then_banned(self):
        self.run_flow([(1, JOB[0])])
        self.assertIn(("delete", 1), self.calls)       # первое: уже удалено («на руки» + «обеды»)
        self.assertNotIn("ban", self.kinds())
        self.run_flow([(2, JOB[1])])
        self.assertIn(("delete", 2), self.calls)
        self.assertIn(("delete_id", 1), self.calls)    # прошлое похожее убрано тоже
        self.assertIn("ban", self.kinds())             # второе удалённое: бан

    def test_normal_newcomer_messages_pass_and_build_trust(self):
        self.run_flow([(1, "Всем привет! Подскажите, как у вас тут всё устроено?"),
                       (2, "Спасибо, понятно, буду смотреть вечером")])
        self.assertEqual([c for c in self.calls if c[0] in ("delete", "ban")], [])
        self.assertEqual(bot.db["clean"]["-100:77"], 2)

    def test_soft_deletion_has_no_strike_and_no_ban(self):
        self.run_flow([(1, "Check this out https://example.com/some-article-about-things and tell me what you think")])
        self.assertIn(("delete", 1), self.calls)
        self.assertNotIn("ban", self.kinds())
        self.assertNotIn("-100:77", bot.db["strikes"])

    def test_trusted_flooder_is_banned_on_sixth_repeat(self):
        bot.db["clean"]["-100:77"] = bot.TRUST_AFTER
        texts = [JOB[0], JOB[1], JOB[2], JOB[0], JOB[1], JOB[2]]
        self.run_flow(list(enumerate(texts, start=1)))
        self.assertEqual(self.kinds().count("ban"), 1)
        self.assertIn(("delete", 6), self.calls)

    # --- обучение по /spam ---
    def test_stealth_spam_passes_until_admin_marks_it(self):
        self.run_flow([(1, STEALTH)], uid=77)
        self.assertNotIn(("delete", 1), self.calls)    # без ключевых слов бот сам его не видит
        self.spam_command(1, STEALTH, author=77)
        self.assertIn(("ban", 77), self.calls)
        self.assertEqual(len(bot.MEMORY.samples), 1)
        self.assertIn("запомнил образец", self.last_report)
        # тот же текст от другого нового аккаунта: удалён и забанен сразу
        self.calls.clear()
        self.run_flow([(2, STEALTH)], uid=88)
        self.assertIn(("delete", 2), self.calls)
        self.assertIn(("ban", 88), self.calls)
        self.assertIn("образец #", self.last_report)

    def test_learned_spam_is_shared_with_other_chat(self):
        self.spam_command(1, STEALTH, author=77, chat=-100)
        self.run_flow([(2, "Привет! " + STEALTH)], uid=88, chat=-200)
        self.assertIn(("delete", 2), self.calls)
        self.assertIn(("ban", 88), self.calls)

    def test_reworded_copy_is_deleted_but_not_banned_at_once(self):
        self.spam_command(1, STEALTH, author=77)
        self.calls.clear()
        reworded = ("Ищу ответственных людей для простой работы из дома, пару часов в день, "
                    "детали напишу")
        self.run_flow([(2, reworded)], uid=88)
        self.assertIn(("delete", 2), self.calls)
        self.assertNotIn(("ban", 88), self.calls)      # только часть текста: предупреждение, не бан

    def test_learned_contact_in_other_text_is_deleted_not_banned(self):
        self.spam_command(1, "Пиши мне @easy_job_ru", author=77)  # короткий текст: запомнится только контакт
        self.assertEqual(list(bot.MEMORY.contacts), ["@easy_job_ru"])
        self.calls.clear()
        self.run_flow([(2, "Всем добрый день, по всем вопросам к @Easy_Job_RU")], uid=88)
        self.assertIn(("delete", 2), self.calls)
        self.assertNotIn(("ban", 88), self.calls)

    def test_trusted_member_quoting_learned_spam_is_never_banned(self):
        self.spam_command(1, STEALTH, author=77)
        self.calls.clear()
        bot.db["clean"]["-100:55"] = bot.TRUST_AFTER
        self.run_flow([(2, "Смотрите, опять пишут: " + STEALTH)], uid=55)
        self.assertNotIn("ban", self.kinds())

    def test_short_message_is_not_learned(self):
        self.spam_command(1, "Привет всем, как дела?", author=77)
        self.assertEqual(bot.MEMORY.samples, {})
        self.assertIn("не запомнен", self.last_report)

    def test_unban_button_forgets_the_sample(self):
        self.spam_command(1, STEALTH, author=77)
        data = self.last_markup.inline_keyboard[0][0].callback_data
        self.assertTrue(data.startswith("unban:-100:77:"), data)
        self.assertLessEqual(len(data.encode()), 64)
        self.press(data)
        self.assertEqual(bot.MEMORY.samples, {})
        self.assertIn(("unban", 77), self.calls)
        self.assertTrue(bot.is_trusted(CHAT, 77))
        self.calls.clear()
        self.run_flow([(2, STEALTH)], uid=88)           # образец забыт: текст снова проходит
        self.assertNotIn(("delete", 2), self.calls)

    def test_memory_survives_restart(self):
        self.spam_command(1, STEALTH, author=77)
        reloaded = bot.load_memory()
        self.assertEqual(set(reloaded.samples), set(bot.MEMORY.samples))
        self.assertIsNotNone(reloaded.match(STEALTH, touch=False))

    # --- рассылка с разных новых аккаунтов ---
    def test_same_text_from_three_new_accounts(self):
        self.run_flow([(1, STEALTH)], uid=71)
        self.assertNotIn(("delete", 1), self.calls)
        self.run_flow([(2, STEALTH)], uid=72)           # второй аккаунт: осторожно удаляем оба
        self.assertIn(("delete", 2), self.calls)
        self.assertIn(("delete_id", 1), self.calls)
        self.assertNotIn("ban", self.kinds())
        self.assertNotIn(f"{CHAT}:72", bot.db["strikes"])
        self.run_flow([(3, STEALTH)], uid=73)           # третий: это рассылка, бан
        self.assertIn(("ban", 73), self.calls)

    # --- поведение новичка ---
    def test_link_right_after_join_is_suspicious(self):
        text = "Всем привет, вот тут подробности https://example.com/page"
        self.run_flow([(1, text)], uid=81)
        self.assertNotIn(("delete", 1), self.calls)     # обычный новичок со ссылкой: не трогаем
        asyncio.run(bot.note_join(CHAT, "Чат", SimpleNamespace(id=82, first_name="A", last_name=None,
                                                               username=None), by_admin=False))
        self.run_flow([(2, text)], uid=82)
        self.assertIn(("delete", 2), self.calls)        # то же сразу после входа: осторожное удаление
        self.assertNotIn("ban", self.kinds())

    def test_hidden_link_is_seen(self):
        msg = make(1, "Всем привет, подробности тут", uid=83,
                   entities=[{"type": "text_link", "offset": 21, "length": 7, "url": "https://t.me/easy_job_ru"}])
        self.assertEqual(bot.hidden_links(msg), ["https://t.me/easy_job_ru"])
        self.spam_command(1, "Пиши мне @easy_job_ru", author=77)
        self.calls.clear()
        asyncio.run(bot.check(msg, edited=False))
        self.assertIn(("delete", 1), self.calls)

    def test_spammy_profile_adds_points_only_for_newcomers(self):
        self.bio[84] = "Заработок от 5000 в день без вложений, пиши в лс @money_fast_bot"
        text = "Всем привет, кому интересно, подробности тут https://example.com/page"
        self.run_flow([(1, text)], uid=84)
        self.assertIn(("delete", 1), self.calls)
        self.assertIn("подозрительный профиль", self.last_report)

    def test_trust_needs_time(self):
        msgs = [(i, f"Нормальное сообщение номер {w}") for i, w in enumerate(["один", "два", "три", "четыре", "пять"])]
        self.run_flow(msgs, uid=85)
        self.assertEqual(bot.db["clean"][f"{CHAT}:85"], 5)
        self.assertFalse(bot.is_trusted(CHAT, 85))      # пять сообщений за минуту — ещё не доверие
        bot.db["first"][f"{CHAT}:85"] = int(time.time()) - 25 * 3600
        self.assertTrue(bot.is_trusted(CHAT, 85))

    # --- кнопка «Я человек» (выключена по умолчанию) ---
    def test_join_check_is_off_by_default(self):
        self.assertFalse(FLAGS_AT_START["JOIN_CHECK"])
        asyncio.run(bot.note_join(CHAT, "Чат", SimpleNamespace(id=86, first_name="A", last_name=None,
                                                               username=None), by_admin=False))
        self.assertNotIn("restrict", self.kinds())

    def test_join_check_when_enabled(self):
        bot.JOIN_CHECK = True
        asyncio.run(bot.note_join(CHAT, "Чат", SimpleNamespace(id=87, first_name="A", last_name=None,
                                                               username=None), by_admin=False))
        self.assertIn(("restrict", 87, False), self.calls)
        self.assertEqual(bot.PENDING, {f"{CHAT}:87": 5000})
        self.assertEqual(self.press(f"human:{CHAT}:87", who=99), ["Эта кнопка для нового участника"])
        self.press(f"human:{CHAT}:87", who=87)
        self.assertIn(("restrict", 87, True), self.calls)
        self.assertIn(("delete_id", 5000), self.calls)
        self.assertEqual(bot.PENDING, {})

    def test_join_check_skips_people_added_by_admin(self):
        bot.JOIN_CHECK = True
        asyncio.run(bot.note_join(CHAT, "Чат", SimpleNamespace(id=89, first_name="A", last_name=None,
                                                               username=None), by_admin=True))
        self.assertNotIn("restrict", self.kinds())

    def test_join_check_only_for_really_new_people_and_not_in_setlog_chat(self):
        bot.JOIN_CHECK = True
        bot.JOIN_CHECK_CHATS = set()
        bot.db["clean"][f"{CHAT}:60"] = 1                      # уже писал в чат, вышел и вернулся
        bot.db["clean"][f"{CHAT}:61"] = bot.TRUST_AFTER        # «свой»
        bot.db["log_to"]["-300"] = 12345                       # чат со своим получателем отчётов со своим получателем отчётов
        self.assertFalse(bot.needs_join_check(CHAT, 60, by_admin=False))
        self.assertFalse(bot.needs_join_check(CHAT, 61, by_admin=False))
        self.assertFalse(bot.needs_join_check(-300, 62, by_admin=False))
        self.assertTrue(bot.needs_join_check(CHAT, 62, by_admin=False))
        bot.JOIN_CHECK_CHATS = {-300}                          # явно перечисленный чат: только он
        try:
            self.assertTrue(bot.needs_join_check(-300, 62, by_admin=False))
            self.assertFalse(bot.needs_join_check(CHAT, 62, by_admin=False))
        finally:
            bot.JOIN_CHECK_CHATS = set()
        bot.DRY_RUN = True
        try:
            self.assertFalse(bot.needs_join_check(CHAT, 62, by_admin=False))
        finally:
            bot.DRY_RUN = False

    def test_join_check_timeout_removes_button_and_reports(self):
        bot.JOIN_CHECK = True
        minutes, bot.JOIN_CHECK_MINUTES = bot.JOIN_CHECK_MINUTES, 0
        try:
            async def flow():
                await bot.note_join(CHAT, "Чат", SimpleNamespace(id=63, first_name="A", last_name=None,
                                                                 username=None), by_admin=False)
                await asyncio.gather(*bot._tasks)
            asyncio.run(flow())
        finally:
            bot.JOIN_CHECK_MINUTES = minutes
        self.assertIn(("delete_id", 5000), self.calls)
        self.assertEqual(bot.PENDING, {})
        self.assertIn("не нажал", self.last_report)
        self.assertEqual(self.last_markup.inline_keyboard[0][0].callback_data, f"human:{CHAT}:63")

    # --- ник-приманка при входе («Маришка 💘 Хочу Кекса🟢Приглашу к себе 🤎 Живу Одна») ---
    SPAM_NAME = ("Маришка 💘", "Хочу Кекса🟢Приглашу к себе 🤎 Живу Одна 😿")
    SPAM_NAME_2 = ("Леночка 💚", "Хочу Кекса🤎Приглашу к себе 🟡 Живу Одна 🥭")

    def join_msg(self, mid, uid, first, last=None, adder=None, username=None):
        """Служебное «... теперь в группе». adder — кто добавил (по умолчанию зашёл сам)."""
        member = {"id": uid, "is_bot": False, "first_name": first, "last_name": last, "username": username}
        sender = member if adder is None else {"id": adder, "is_bot": False, "first_name": "Админ"}
        return Message.model_validate({
            "message_id": mid, "date": 1, "chat": {"id": CHAT, "type": "supergroup", "title": "Чат"},
            "from": sender, "new_chat_members": [member]})

    def leave_msg(self, mid, uid, by=None):
        user = {"id": uid, "is_bot": False, "first_name": "Ушедший"}
        sender = user if by is None else {"id": by, "is_bot": by == bot.MY_ID, "first_name": "Бот"}
        return Message.model_validate({
            "message_id": mid, "date": 1, "chat": {"id": CHAT, "type": "supergroup", "title": "Чат"},
            "from": sender, "left_chat_member": user})

    def member_update(self, uid, first, last=None):
        """Обновление chat_member: приходит и когда служебные сообщения о входе скрыты."""
        user = {"id": uid, "is_bot": False, "first_name": first, "last_name": last}
        return ChatMemberUpdated.model_validate({
            "chat": {"id": CHAT, "type": "supergroup", "title": "Чат"}, "from": user, "date": 1,
            "old_chat_member": {"status": "left", "user": user},
            "new_chat_member": {"status": "member", "user": user}})

    def join(self, mid, uid, first, last=None, **kw):
        asyncio.run(bot.check(self.join_msg(mid, uid, first, last, **kw), edited=False))

    def test_bait_name_is_banned_and_join_message_deleted(self):
        self.join(1, 90, *self.SPAM_NAME)
        self.assertIn(("ban", 90), self.calls)
        self.assertIn(("delete", 1), self.calls)                 # «Маришка ... теперь в группе» убрано
        self.assertIn("ник-приманка при входе: БАН", self.last_report)
        self.assertIn("«хочу кекса»", self.last_report)
        self.assertEqual(self.last_markup.inline_keyboard[0][0].callback_data, f"unban:{CHAT}:90")
        asyncio.run(bot.on_chat_member(self.member_update(90, *self.SPAM_NAME)))  # тот же вход вторым путём
        self.assertEqual(self.kinds().count("ban"), 1)            # без второго бана
        self.assertEqual(self.kinds().count("send"), 1)           # и без второго отчёта

    def test_second_screenshot_account_is_banned_too(self):
        self.join(1, 90, *self.SPAM_NAME)
        self.join(2, 91, *self.SPAM_NAME_2)
        self.assertIn(("ban", 91), self.calls)
        self.assertIn(("delete", 2), self.calls)
        self.assertIn("тот же шаблон ника", self.last_report)

    def test_bait_name_when_join_messages_are_hidden(self):
        asyncio.run(bot.on_chat_member(self.member_update(91, *self.SPAM_NAME)))
        self.assertIn(("ban", 91), self.calls)
        self.join(2, 91, *self.SPAM_NAME)                       # служебное пришло позже
        self.assertIn(("delete", 2), self.calls)
        self.assertEqual(self.kinds().count("ban"), 1)

    def test_bait_name_beats_join_button(self):
        bot.JOIN_CHECK = True
        self.join(3, 92, *self.SPAM_NAME)
        self.assertIn(("ban", 92), self.calls)
        self.assertNotIn("restrict", self.kinds())               # кнопку «Я человек» не показываем
        self.assertEqual(bot.PENDING, {})

    def test_wave_of_one_template_bans_all_and_cleans_earlier_join(self):
        # Шаблон без слов-приманок: первый вход ничем не выделяется
        self.join(10, 100, "Оля", "Продаю кроссовки найк дешево")
        self.assertEqual(self.calls, [])
        # второй с тем же шаблоном (имя и эмодзи другие) — это волна: бан обоих, убрать оба «теперь в группе»
        self.join(11, 101, "Катя 🔥🔥", "Продаю кроссовки найк дешево 👟")
        self.assertIn(("ban", 101), self.calls)
        self.assertIn(("delete", 11), self.calls)
        self.assertIn(("ban", 100), self.calls)
        self.assertIn(("delete_id", 10), self.calls)
        self.assertIn("Заодно забанены", self.last_report)
        datas = [row[0].callback_data for row in self.last_markup.inline_keyboard]
        self.assertEqual(datas, [f"unban:{CHAT}:101", f"unban:{CHAT}:100"])

    def test_wave_without_any_bait_only_removes_join_message(self):
        self.join(12, 102, "Иван", "Петрович из Тверской области")
        self.join(13, 103, "Пётр", "Петрович из Тверской области")    # совпало, но ни приманки, ни эмодзи
        self.assertIn(("delete", 13), self.calls)
        self.assertNotIn("ban", self.kinds())
        self.assertEqual(self.last_markup.inline_keyboard[0][0].callback_data, f"trust:{CHAT}:103")

    def test_one_bait_phrase_removes_join_message_without_ban(self):
        self.join(5, 94, "Живу одна")
        self.assertIn(("delete", 5), self.calls)
        self.assertNotIn("ban", self.kinds())
        self.assertIn("без бана (сомнительно)", self.last_report)
        self.assertEqual(self.last_markup.inline_keyboard[0][0].callback_data, f"trust:{CHAT}:94")
        self.press(f"trust:{CHAT}:94")                                   # админ: это человек
        self.assertTrue(bot.is_trusted(CHAT, 94))

    def test_bait_plus_many_emoji_is_banned(self):
        self.join(6, 95, "Аня 18+ 🔥🔥🔥")
        self.assertIn(("ban", 95), self.calls)

    def test_bait_in_username_or_link_in_name(self):
        self.join(7, 96, "Катя", username="sexy_katya_dating")        # чистое имя, приманка в username
        self.assertIn(("delete", 7), self.calls)
        self.assertNotIn("ban", self.kinds())
        self.join(8, 97, "Маша 💋 t.me/hot_chat_x приглашу к себе")    # ссылка + приманка в имени
        self.assertIn(("ban", 97), self.calls)

    def test_ordinary_or_admin_added_or_trusted_join_is_left_alone(self):
        for i, name in enumerate(["Анна 🌸", "Игорь ⚔️ DM", "Анна Парнова", "Маша 🌸💐🌷 Цветы на заказ",
                                  "Сергей 🎲 настолки", "Ольга Сергеевна Иванова"]):
            self.join(20 + i, 120 + i, name)
        self.join(30, 130, *self.SPAM_NAME, adder=ADMIN)                # привёл админ
        bot.make_trusted(CHAT, 131)                                     # «свой» вернулся
        self.join(31, 131, *self.SPAM_NAME)
        self.assertNotIn("ban", self.kinds())
        self.assertNotIn("delete", self.kinds())

    def test_bait_name_dry_run_only_reports(self):
        bot.DRY_RUN = True
        try:
            self.join(8, 97, *self.SPAM_NAME)
        finally:
            bot.DRY_RUN = False
        self.assertNotIn("ban", self.kinds())
        self.assertNotIn("delete", self.kinds())
        self.assertIn("DRY-RUN", self.last_report)
        self.assertIsNone(self.last_markup)

    def test_name_check_switch_off(self):
        bot.NAME_CHECK = False
        try:
            self.join(9, 98, *self.SPAM_NAME)
        finally:
            bot.NAME_CHECK = True
        self.assertNotIn("ban", self.kinds())

    def test_message_from_bait_name_is_deleted_and_banned(self):
        asyncio.run(bot.check(make(10, "Привет всем", uid=99, first=self.SPAM_NAME[0], last=self.SPAM_NAME[1]),
                              edited=False))
        self.assertIn(("delete", 10), self.calls)
        self.assertIn(("ban", 99), self.calls)

    def test_spam_command_on_join_message_learns_name_template(self):
        name = ("Маша", "Скидки на обувь тут")       # без приманки: бот сам не трогает
        self.join(40, 140, *name)
        self.assertEqual(self.calls, [])
        cmd = make(9040, "/spam", uid=ADMIN, first="Админ", last="",
                   reply={"message_id": 40, "date": 1, "chat": {"id": CHAT, "type": "supergroup", "title": "Чат"},
                          "from": {"id": 140, "is_bot": False, "first_name": name[0], "last_name": name[1]},
                          "new_chat_members": [{"id": 140, "is_bot": False, "first_name": name[0],
                                                "last_name": name[1]}]})
        asyncio.run(bot.manual_spam(cmd))
        self.assertIn(("ban", 140), self.calls)
        self.assertIn(("delete", 40), self.calls)       # служебное сообщение
        self.assertIn(("delete", 9040), self.calls)     # и сама команда
        self.assertIn("запомнил шаблон ника", self.last_report)
        sid = self.last_markup.inline_keyboard[0][0].callback_data.split(":")[3]
        self.assertEqual(len(bot.MEMORY.names), 1)
        self.calls.clear()
        self.join(41, 141, "Даша", "Скидки на обувь тут")   # другой аккаунт, тот же шаблон
        self.assertIn(("ban", 141), self.calls)
        self.assertIn(f"образец #{sid}", self.last_report)
        self.press(f"unban:{CHAT}:140:{sid}")               # ошибся: разбанить и забыть образец
        self.assertEqual(bot.MEMORY.names, {})

    def test_spam_command_on_message_also_learns_name_template(self):
        self.spam_command(1, "Привет", author=150)  # raw(): ник «Spam Er» — не шаблон, учить нечего
        self.assertEqual(bot.MEMORY.names, {})
        cmd = make(9001, "/spam", uid=ADMIN, first="Админ", last="",
                   reply={**raw(2, "Привет", uid=151), "from": {"id": 151, "is_bot": False, "first_name": "Лиза",
                                                                 "last_name": "Скидки на обувь тут"}})
        asyncio.run(bot.manual_spam(cmd))
        self.assertEqual(len(bot.MEMORY.names), 1)

    # --- флаг «удалять все сообщения о входе и выходе» (выключен по умолчанию) ---
    def test_service_messages_are_kept_by_default(self):
        self.assertFalse(FLAGS_AT_START["DELETE_SERVICE"])
        self.join(50, 160, "Анна")
        asyncio.run(bot.check(self.leave_msg(51, 160), edited=False))
        self.assertNotIn("delete", self.kinds())
        self.assertEqual(bot.db["clean"].get(f"{CHAT}:160", 0), 0)  # выход не считается «чистым» сообщением

    def test_delete_all_service_messages_flag(self):
        bot.DELETE_SERVICE = True
        try:
            self.join(52, 161, "Анна")
            asyncio.run(bot.check(self.leave_msg(53, 161), edited=False))
            bot.DELETE_SERVICE_CHATS = {-300}                     # только в другом чате
            self.join(54, 162, "Олег")
            bot.DELETE_SERVICE_CHATS = set()
            bot.DRY_RUN = True
            self.join(55, 163, "Олег")
        finally:
            bot.DELETE_SERVICE = False
            bot.DELETE_SERVICE_CHATS = set()
            bot.DRY_RUN = False
        self.assertIn(("delete", 52), self.calls)
        self.assertIn(("delete", 53), self.calls)
        self.assertNotIn(("delete", 54), self.calls)
        self.assertNotIn(("delete", 55), self.calls)
        self.assertNotIn("ban", self.kinds())

    def test_bot_removal_notice_is_deleted(self):
        asyncio.run(bot.check(self.leave_msg(56, 164, by=bot.MY_ID), edited=False))  # «бот удалил Маришка ...»
        self.assertIn(("delete", 56), self.calls)

    # --- чат по настолкам: обычная лексика не режется даже у новичка ---
    BOARD_GAMES = [
        "Кто в субботу на игротеку? Будем играть в Брасс и Серп, начало в 12",
        "Ставка в аукционе Энергосети дошла до 40, я пас",
        "Мой ход: кидаю кубики, выпало две шестёрки",
        "Продам Каркассон с дополнениями, 2500 руб, состояние отличное, пишите в лс",
        "Вот объявление https://www.avito.ru/moskva/igry/karkasson_123456 , пишите в личку, отдам дешевле",
        "В Мосигре скидки 20% на все настолки до воскресенья https://www.mosigra.ru/",
        "Рейтинг на BGG 8.1 https://boardgamegeek.com/boardgame/224517/brass-birmingham",
        "Турнир по Манчкину 15 числа, вход бесплатный, призы от магазина",
        "Финальный матч турнира по Кодовым именам завтра, кто придёт болеть?",
        "Карты в протекторах, коробка целая. Отдам бесплатно, если заберёте сегодня",
        "Сливаю коллекцию: Глумхейвен, Остров духов, 7 чудес. Цены от 1500 ₽, пишите в лс",
        "Делаем ставки, кто победит в финале турнира? Матч в 19:00",
        "Обменяю Ужас Аркхэма на Древний ужас, самовывоз",
        "Продаю: Спящие боги 3500, Немезида 6000. Торг. +7 999 000-00-00",
        "Брал на hobbygames.ru, пришло за 3 дня, бесплатная доставка от 3000",
        "Скидываемся на коробку Немезиды по 1500 с человека",
    ]

    def test_board_game_chat_vocabulary_passes(self):
        bot.db["log_to"][str(CHAT)] = 555        # чат знакомого со своим получателем отчётов (/setlog)
        for i, text in enumerate(self.BOARD_GAMES):
            asyncio.run(bot.check(make(200 + i, text, uid=300 + i, first="Игрок", last=str(i)), edited=False))
        self.assertNotIn("delete", self.kinds())
        self.assertNotIn("ban", self.kinds())
        self.assertEqual(self.calls, [])          # и без отчётов

    def test_board_game_chat_still_catches_spam(self):
        bot.db["log_to"][str(CHAT)] = 555
        self.run_flow([(1, JOB[0])], uid=301)                         # подработка «на руки»
        self.run_flow([(2, "Сливаю договорные матчи, пиши в лс @bet_insider")], uid=302)
        self.run_flow([(3, "Отдам бесплатно, подробности t.me/free_games_x")], uid=303)  # t.me — не «безопасная»
        self.assertIn(("delete", 1), self.calls)
        self.assertIn(("delete", 2), self.calls)
        self.assertNotIn(("delete", 3), self.calls)   # одна ссылка у новичка: только очки, без удаления

    # --- второе мнение Claude (выключено по умолчанию) ---
    def make_llm(self, spam, confidence=90):
        sent = []

        class FakeMessages:
            async def create(self, **kw):
                sent.append(kw)
                body = f'{{"spam": {str(spam).lower()}, "confidence": {confidence}, "reason": "реклама"}}'
                return SimpleNamespace(stop_reason="end_turn", content=[SimpleNamespace(type="text", text=body)],
                                       usage=SimpleNamespace(input_tokens=500, output_tokens=40))

        bot.LLM = LlmChecker(client=SimpleNamespace(messages=FakeMessages()))
        return sent

    def test_llm_is_off_by_default(self):
        self.assertFalse(FLAGS_AT_START["LLM_CHECK"])
        self.assertIsNone(FLAGS_AT_START["LLM"])

    def test_llm_spam_opinion_deletes_softly(self):
        sent = self.make_llm(spam=True)
        self.run_flow([(1, "Есть интересное предложение для всех, пишите @some_offer_x")], uid=90)
        self.assertEqual(len(sent), 1)
        self.assertNotIn("Aditya", str(sent[0]))       # имя наружу не уходит
        self.assertIn(("delete", 1), self.calls)
        self.assertNotIn("ban", self.kinds())
        self.assertNotIn(f"{CHAT}:90", bot.db["strikes"])
        self.assertIn("второе мнение Claude", self.last_report)

    def test_llm_not_spam_keeps_message(self):
        self.make_llm(spam=False, confidence=95)
        self.run_flow([(1, "Есть интересное предложение для всех, пишите @some_offer_x")], uid=91)
        self.assertNotIn(("delete", 1), self.calls)

    def test_llm_never_gets_setlog_chat(self):
        sent = self.make_llm(spam=True)
        bot.db["log_to"][str(-300)] = 12345              # чат со своим получателем отчётов: свой получатель отчётов
        self.run_flow([(1, "Есть интересное предложение для всех, пишите @some_offer_x")], uid=92, chat=-300)
        self.assertEqual(sent, [])

    def test_llm_skips_plain_greetings_and_trusted(self):
        sent = self.make_llm(spam=True)
        self.run_flow([(1, "Всем привет! Как у вас тут дела сегодня?")], uid=93)
        bot.db["clean"][f"{CHAT}:94"] = bot.TRUST_AFTER
        self.run_flow([(2, "Есть интересное предложение для всех, пишите @some_offer_x")], uid=94)
        self.assertEqual(sent, [])

    def test_main_accepts_the_get_me_model_used_by_aiogram(self):
        identity = GetMe.__returning__.model_construct(username="sample_moderator_bot")
        with patch.object(bot.bot, "get_me", new=AsyncMock(return_value=identity)), \
                patch.object(bot.dp, "start_polling", new_callable=AsyncMock) as start_polling, \
                patch.object(bot, "BOT_USERNAME", None), patch.object(bot, "LOG_CHAT", None):
            asyncio.run(bot.main())
            self.assertEqual(bot.BOT_USERNAME, identity.username)
        start_polling.assert_awaited_once()

    def test_dry_run_blocks_manual_spam_callbacks_and_persistent_changes(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(bot, "DRY_RUN", True), \
                patch.object(bot, "DB_FILE", Path(tmp) / "state.json"), \
                patch.object(bot, "LEARN_FILE", Path(tmp) / "learned.json"):
            self.spam_command(1, STEALTH)
            for action in ("unban", "trust", "human", "unch", "forget"):
                self.assertIn("DRY-RUN", self.press(f"{action}:{CHAT}:77")[0])
            asyncio.run(bot.set_log(make(2, "/setlog", uid=ADMIN)))
            self.run_flow([(3, "Добрый вечер, всем хороших выходных!"), (4, JOB[0])])
            self.assertEqual(set(self.kinds()), {"reply", "send"})
            self.assertIn("DRY-RUN", self.last_report)
            self.assertEqual(bot.db["clean"][f"{CHAT}:77"], 1)
            self.assertFalse(bot.db["strikes"])
            self.assertFalse(bot.db["log_to"])
            self.assertFalse(bot.MEMORY.samples)
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_failed_delete_does_not_record_strike(self):
        self.delete_ok = False
        self.run_flow([(1, JOB[0])])
        self.assertNotIn(f"{CHAT}:77", bot.db["strikes"])
        self.assertIn("удаление не подтверждено Telegram", self.last_report)
        self.delete_ok = True
        self.run_flow([(2, JOB[1])])
        self.assertEqual(bot.db["strikes"][f"{CHAT}:77"], 1)
        self.assertNotIn("ban", self.kinds())

    def test_unconfirmed_ban_has_no_unban_button(self):
        self.ban_ok = False
        self.run_flow([(1, JOB[0]), (2, JOB[1])])
        self.assertIn("бан не подтверждён Telegram", self.last_report)
        self.assertIsNone(self.last_markup)

    def test_failed_unban_does_not_change_trust_or_memory(self):
        self.spam_command(1, STEALTH)
        data = self.last_markup.inline_keyboard[0][0].callback_data
        with patch.object(bot.bot, "unban_chat_member", AsyncMock(side_effect=TimeoutError)):
            self.assertEqual(self.press(data), ["Telegram не подтвердил разбан"])
        self.assertFalse(bot.is_trusted(CHAT, 77))
        self.assertTrue(bot.MEMORY.samples)

    def test_unconfirmed_channel_ban_and_unban_are_reported_accurately(self):
        self.spam_command(1, STEALTH)
        sid = next(iter(bot.MEMORY.samples))
        message = make(2, STEALTH, sender_chat={"id": -101, "type": "channel", "title": "Канал"})
        with patch.object(bot.bot, "ban_chat_sender_chat", AsyncMock(return_value=False)) as ban_channel:
            asyncio.run(bot.check(message, edited=False))
        ban_channel.assert_awaited_once_with(CHAT, -101)
        self.assertIn("бан не подтверждён Telegram", self.sent_bodies[-2])
        data = self.last_markup.inline_keyboard[0][0].callback_data
        self.assertTrue(data.startswith("forget:"))
        with patch.object(bot.bot, "unban_chat_sender_chat", AsyncMock(return_value=False)):
            self.assertEqual(self.press(f"unch:{CHAT}:-101:{sid}"), ["Telegram не подтвердил разбан канала"])
        self.assertIn(sid, bot.MEMORY.samples)
        recovery = self.callback_edits[-1]
        self.assertEqual([row[0].callback_data for row in recovery.inline_keyboard], [f"unch:{CHAT}:-101:{sid}", data])
        self.press(data, markup=recovery)
        self.assertNotIn(sid, bot.MEMORY.samples)
        self.assertEqual([row[0].callback_data for row in self.callback_edits[-1].inline_keyboard], [f"unch:{CHAT}:-101"])

    def test_forget_can_retry_after_disk_failure(self):
        self.spam_command(1, STEALTH)
        sid = next(iter(bot.MEMORY.samples))
        data = f"forget:{CHAT}:-101:{sid}"
        with patch.object(Path, "write_text", side_effect=OSError("disk full")):
            self.assertIn("Образец остался", self.press(data)[0])
        self.assertIn(sid, bot.MEMORY.samples)
        self.assertEqual(self.callback_edits, [])

        self.assertIn("Образец спама забыт", self.press(data)[0])
        self.assertNotIn(sid, bot.load_memory().samples)

    def test_manual_channel_learning_can_be_undone_when_ban_fails(self):
        target = raw(1, STEALTH)
        target["sender_chat"] = {"id": -101, "type": "channel", "title": "Канал"}
        with patch.object(bot.bot, "ban_chat_sender_chat", AsyncMock(return_value=False)):
            asyncio.run(bot.manual_spam(make(2, "/spam", uid=ADMIN, reply=target)))
        self.assertTrue(bot.MEMORY.samples)
        data = self.last_markup.inline_keyboard[0][0].callback_data
        self.assertTrue(data.startswith("forget:"))
        self.press(data)
        self.assertFalse(bot.MEMORY.samples)

    def test_confirmed_actions_still_report_when_disk_write_fails(self):
        with patch.object(Path, "write_text", side_effect=OSError("disk full")):
            self.spam_command(1, STEALTH, author=77)
            self.assertIn("память не сохранена на диск", self.last_report)
            self.assertTrue(self.last_markup.inline_keyboard[0][0].callback_data.startswith("unban:"))
            self.run_flow([(2, STEALTH)], uid=78)
        self.assertIn(("ban", 78), self.calls)
        self.assertIn("страйк не сохранён на диск", self.last_report)
        self.assertTrue(self.last_markup.inline_keyboard[0][0].callback_data.startswith("unban:"))

    def test_simultaneous_join_wave_does_not_repeat_pending_ban(self):
        first = self.join_msg(1, 90, *self.SPAM_NAME).new_chat_members[0]
        second = self.join_msg(2, 91, *self.SPAM_NAME_2).new_chat_members[0]
        requested = []

        async def flow():
            started, release = asyncio.Event(), asyncio.Event()

            async def fake_ban(chat_id, user_id):
                requested.append(user_id)
                if user_id == first.id and requested.count(first.id) == 1:
                    started.set()
                    await release.wait()
                return True

            with patch.object(bot.bot, "ban_chat_member", fake_ban):
                earlier = asyncio.create_task(bot.check_join_name(CHAT, "Чат", first, False))
                await asyncio.wait_for(started.wait(), timeout=1)
                try:
                    await asyncio.wait_for(bot.check_join_name(CHAT, "Чат", second, False), timeout=1)
                finally:
                    release.set()
                    await earlier

        asyncio.run(flow())
        self.assertEqual(requested, [first.id, second.id])

    def test_join_wave_ban_survives_inflight_profile_lookup(self):
        name = "Я живу одна в Москве"
        first = self.join_msg(1, 90, "Анна", name).new_chat_members[0]
        second = self.join_msg(2, 91, "Мария", name).new_chat_members[0]

        async def flow():
            started, release = asyncio.Event(), asyncio.Event()

            async def fake_profile(user_id, chat_id):
                if user_id == first.id:
                    started.set()
                    await release.wait()
                return [], []

            with patch.object(bot, "profile_signals", fake_profile):
                earlier = asyncio.create_task(bot.check_join_name(CHAT, "Чат", first, False))
                await asyncio.wait_for(started.wait(), timeout=2)
                try:
                    self.assertEqual(await bot.check_join_name(CHAT, "Чат", second, False), "ban")
                finally:
                    release.set()
                    verdict = await earlier
                self.assertEqual(verdict, "ban")

        asyncio.run(flow())
        self.assertEqual(bot.JOIN_VERDICT[f"{CHAT}:90"][1], "ban")
        self.assertEqual(self.kinds().count("send"), 1)

    def test_failed_join_restriction_does_not_create_challenge(self):
        self.restrict_ok = False
        bot.JOIN_CHECK = True
        asyncio.run(bot.on_chat_member(self.member_update(90, "Анна", "Иванова")))
        self.assertEqual(self.kinds(), ["restrict"])
        self.assertEqual(bot.PENDING, {})

    def test_join_restriction_timeout_is_confirmed_by_readback(self):
        now = 1780000000
        bot.JOIN_CHECK = True
        update = self.member_update(90, "Анна", "Иванова")
        until = datetime.fromtimestamp(now + bot.JOIN_CHECK_HOURS * 3600, timezone.utc)
        member = ChatMemberRestricted.model_construct(is_member=True, can_send_messages=False, until_date=until)
        with patch.object(bot.time, "time", return_value=now), \
                patch.object(bot.bot, "restrict_chat_member", AsyncMock(side_effect=TimeoutError)), \
                patch.object(bot.bot, "get_chat_member", AsyncMock(return_value=member)):
            asyncio.run(bot.on_chat_member(update))
        self.assertEqual(self.kinds(), ["send"])
        self.assertEqual(bot.PENDING, {f"{CHAT}:90": 5000})

    def test_failed_challenge_and_rollback_notify_moderator(self):
        bot.JOIN_CHECK = True
        original_send = bot.bot.send_message

        async def send(chat_id, text, **kwargs):
            if chat_id == CHAT:
                return False
            return await original_send(chat_id, text, **kwargs)

        update = self.member_update(90, "Анна", "Иванова")
        with patch.object(bot.bot, "send_message", send), \
                patch.object(bot.bot, "restrict_chat_member", AsyncMock(side_effect=[True, False])) as restrict:
            asyncio.run(bot.on_chat_member(update))
        self.assertEqual(restrict.await_count, 2)
        self.assertIn("Telegram подтвердил ограничение", self.last_report)
        self.assertIn("id 90", self.last_report)
        self.assertEqual(self.last_markup.inline_keyboard[0][0].callback_data, f"human:{CHAT}:90")

    def test_join_restriction_unknown_outcome_notifies_without_rollback(self):
        bot.JOIN_CHECK = True
        update = self.member_update(90, "Анна", "Иванова")
        with patch.object(bot.bot, "restrict_chat_member", AsyncMock(side_effect=TimeoutError)) as restrict, \
                patch.object(bot.bot, "get_chat_member", AsyncMock(side_effect=TimeoutError)):
            asyncio.run(bot.on_chat_member(update))
        self.assertEqual(restrict.await_count, 1)
        self.assertEqual(bot.PENDING, {})
        self.assertIn("Не удалось подтвердить ограничение", self.last_report)
        self.assertIn(f"id {CHAT}", self.last_report)
        self.assertIn("id 90", self.last_report)
        self.assertIsNone(self.last_markup)

    def test_failed_log_destination_does_not_change_route(self):
        self.send_ok = False
        asyncio.run(bot.set_log(make(1, "/setlog", uid=ADMIN)))
        self.assertFalse(bot.db["log_to"])
        self.assertIn("Telegram не подтвердил доставку", self.calls[-1][2])

    def test_log_retention_keeps_current_and_unreadable_records(self):
        now = 1780000000
        cutoff = now - 3 * 24 * 3600
        expired = json.dumps({"ts": cutoff - 1}).encode() + b"\n"
        legacy = json.dumps({"time": datetime.fromtimestamp(cutoff - 10).isoformat()}).encode() + b"\n"
        boundary = json.dumps({"ts": cutoff}).encode() + b"\n"
        fresh = json.dumps({"ts": now}).encode() + b"\n"
        unknown = b"\xff incomplete\n"
        with tempfile.TemporaryDirectory() as tmp, patch.object(bot.time, "time", return_value=now):
            journal = Path(tmp) / "journal.jsonl"
            diagnostic = Path(tmp) / "bot.log.jsonl"
            journal.write_bytes(expired + legacy + boundary + fresh + unknown)
            diagnostic.write_bytes(expired + fresh)
            journal.chmod(0o600)
            with patch.object(bot, "JOURNAL_FILE", journal), patch.object(bot, "DIAGNOSTIC_FILE", diagnostic):
                bot.prune_logs()
            self.assertEqual(journal.read_bytes(), boundary + fresh + unknown)
            self.assertEqual(diagnostic.read_bytes(), fresh)
            if os.name == "posix":
                self.assertEqual(journal.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
