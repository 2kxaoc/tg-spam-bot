"""Проверка: доходит ли компьютер до Telegram и принимает ли Telegram токен из .env."""
import asyncio
import os
import socket

from aiogram import Bot
from aiogram.client.session.aiohttp import AiohttpSession
from dotenv import load_dotenv

load_dotenv()


async def attempt(label, ipv4=False):
    session = AiohttpSession(proxy=os.getenv("PROXY_URL") or None)
    if ipv4:
        session._connector_init["family"] = socket.AF_INET
    bot = Bot(os.environ["BOT_TOKEN"], session=session)
    try:
        me = await bot.get_me()
        print(f"{label}: OK, бот @{me.username}; видит все сообщения без админки: {me.can_read_all_group_messages}")
    except Exception as e:  # noqa: BLE001
        print(f"{label}: ОШИБКА {type(e).__name__}: {str(e)[:150]}")
    finally:
        await bot.session.close()


async def main():
    await attempt("обычное подключение")
    await attempt("обычное подключение (повтор)")
    await attempt("только IPv4", ipv4=True)


asyncio.run(main())
