#!/usr/bin/env python3
"""
VLESS over WebSocket сервер на aiohttp.
Совместим с хостингами типа Bothost (отвечает на HTTP Health Checks).
Совместим с Happ, Hiddify, v2rayN, NekoRay, v2rayNG.
"""

import asyncio
import struct
import socket
import uuid as uuid_mod
import urllib.request
import urllib.parse
import logging
import os
from pathlib import Path
from aiohttp import web

# ================= НАСТРОЙКИ =================
# ВАЖНО: Укажите здесь порт, который прописан в панели управления Bothost!
# Обычно это 8080, 3000 или 80. Если в панели написано "Port: 8080", пишите 8080.
PORT = 8080  

WS_PATH = "/ws"      # Путь WebSocket (должен совпадать с настройками в Happ)
# =============================================

USER_UUID = "d19fea7d-f65c-41d7-9226-b2c3e54d7558" # Ваш UUID из лога

BASE_DIR = Path(__file__).parent.resolve()
LOG_FILE = BASE_DIR / "vpn.log"
INFO_FILE = BASE_DIR / "vpn_info.txt"

# ===== Настройка логирования =====
def setup_logger() -> logging.Logger:
    logger = logging.getLogger("vpn")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.handlers.clear()
    fmt = logging.Formatter(fmt="%(asctime)s | %(levelname)-7s | %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    fh = logging.FileHandler(LOG_FILE, encoding="utf-8", mode="a")
    fh.setFormatter(fmt)
    logger.addHandler(fh)
    return logger

logger = setup_logger()

# ===== Парсинг VLESS handshake =====
def parse_vless_request(data: bytes):
    if len(data) < 1 + 16 + 1 + 1 + 2 + 1:
        raise ValueError("too short")
    version = data[0]
    if version != 0:
        raise ValueError(f"unsupported version {version}")
    
    client_uuid = str(uuid_mod.UUID(bytes=data[1:17]))
    offset = 17
    add_len = data[offset]
    offset += 1 + add_len
    
    if len(data) < offset + 4:
        raise ValueError("truncated before command")
    
    command = data[offset]
    port = struct.unpack("!H", data[offset + 1:offset + 3])[0]
    atyp = data[offset + 3]
    offset += 4
    
    if atyp == 1:  # IPv4
        host = socket.inet_ntoa(data[offset:offset + 4])
        offset += 4
    elif atyp == 2:  # Domain
        dlen = data[offset]
        offset += 1
        host = data[offset:offset + dlen].decode("utf-8", errors="replace")
        offset += dlen
    elif atyp == 3:  # IPv6
        host = socket.inet_ntop(socket.AF_INET6, data[offset:offset + 16])
        offset += 16
    else:
        raise ValueError(f"unknown atyp {atyp}")
        
    if len(data) < offset + 1:
        raise ValueError("truncated add2 len")
    add2_len = data[offset]
    offset += 1 + add2_len
    
    if command != 1:
        raise ValueError(f"unsupported command {command} (only TCP=1)")
        
    return client_uuid, host, port

# ===== Обработчик WebSocket =====
async def websocket_handler(request):
    ws = web.WebSocketResponse(max_msg_size=2**20)
    await ws.prepare(request)
    
    # Проверяем путь (на всякий случай, хотя роутер и так проверит)
    if request.path != WS_PATH:
        await ws.close(code=1008, message=b"Not Found")
        return ws

    try:
        # Первый фрейм должен быть VLESS handshake
        msg = await asyncio.wait_for(ws.receive(), timeout=15)
        if msg.type != web.WSMsgType.BINARY:
            logger.warning("Ожидался бинарный фрейм VLESS, получено другое")
            await ws.close(code=1002, message=b"Invalid VLESS")
            return ws

        try:
            client_uuid, host, port = parse_vless_request(msg.data)
        except ValueError as e:
            logger.warning(f"Невалидный VLESS handshake: {e}")
            await ws.close(code=1002, message=b"Invalid VLESS")
            return ws

        if client_uuid != USER_UUID:
            logger.warning(f"Неверный UUID от {request.remote}")
            await ws.close(code=1008, message=b"Unauthorized")
            return ws

        logger.info(f"CONNECT {host}:{port} (uuid={client_uuid[:8]}...)")

        # Подключаемся к целевому серверу
        try:
            tcp_reader, tcp_writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=10
            )
        except asyncio.TimeoutError:
            logger.warning(f"Timeout: {host}:{port}")
            await ws.close(code=1011, message=b"Target timeout")
            return ws
        except ConnectionRefusedError:
            logger.warning(f"Refused: {host}:{port}")
            await ws.close(code=1011, message=b"Connection refused")
            return ws
        except socket.gaierror:
            logger.warning(f"Host not found: {host}")
            await ws.close(code=1011, message=b"Host not found")
            return ws
        except OSError as e:
            logger.warning(f"OS error {host}:{port}: {e}")
            await ws.close(code=1011, message=b"OS error")
            return ws

        # Двунаправленная пересылка
        async def ws_to_tcp():
            try:
                async for msg in ws:
                    if msg.type == web.WSMsgType.BINARY:
                        tcp_writer.write(msg.data)
                        await tcp_writer.drain()
                    elif msg.type == web.WSMsgType.CLOSE:
                        break
            except Exception:
                pass
            finally:
                try: tcp_writer.close()
                except Exception: pass

        async def tcp_to_ws():
            try:
                while True:
                    data = await tcp_reader.read(65536)
                    if not data:
                        break
                    await ws.send_bytes(data)
            except Exception:
                pass
            finally:
                try: await ws.close()
                except Exception: pass

        await asyncio.gather(ws_to_tcp(), tcp_to_ws())

    except asyncio.TimeoutError:
        pass
    except Exception as e:
        logger.error(f"Ошибка: {e}")
        
    return ws

# ===== HTTP Health Check (КРИТИЧНО ДЛЯ BOTHOST) =====
async def health_check(request):
    """Отвечает на обычные HTTP запросы, чтобы хостинг не убивал процесс."""
    return web.Response(text="VPN Server is running OK", content_type="text/plain")

# ===== Запись vpn_info.txt =====
def write_info_file(domain: str, key: str, status: str = "RUNNING"):
    content = f"""===============================================
  VLESS over WebSocket — информация о сервере
===============================================

Статус:       {status}
Домен:        {domain}
Внутренний порт скрипта: {PORT}
WS путь:      {WS_PATH}
UUID:         {USER_UUID}

-----------------------------------------------
КЛЮЧ ДЛЯ ПОДКЛЮЧЕНИЯ (скопируйте в Happ):
-----------------------------------------------
{key}
-----------------------------------------------

ВАЖНО: В панели Bothost должен быть указан порт {PORT}.
===============================================
"""
    with open(INFO_FILE, "w", encoding="utf-8") as f:
        f.write(content)

# ===== Точка входа =====
async def main():
    app = web.Application()
    
    # Роут для проверки работоспособности (для хостинга)
    app.router.add_get('/', health_check)
    app.router.add_get('/ping', health_check)
    
    # Роут для WebSocket VPN
    app.router.add_get(WS_PATH, websocket_handler)

    # Ваш домен от Bothost
    domain = "bot-1796227825-3744-tygaimaks.bothost.tech"
    
    # Формируем ключ. 
    # security=tls, потому что Bothost принимает HTTPS снаружи.
    # Порт 443, потому что это стандартный внешний порт для https:// доменов.
    params = urllib.parse.urlencode({
        "encryption": "none",
        "security": "tls",
        "type": "ws",
        "path": WS_PATH,
        "sni": domain
    })
    key = f"vless://{USER_UUID}@{domain}:443?{params}#MyVPN"

    write_info_file(domain, key, status="STARTING")
    
    logger.info("=" * 60)
    logger.info("Запуск VLESS сервера (aiohttp)...")
    logger.info(f"Слушаю порт: {PORT} (убедитесь, что он совпадает с панелью Bothost!)")
    logger.info(f"Домен: {domain}")
    logger.info(f"Ключ: {key}")
    logger.info("=" * 60)

    # Запускаем сервер. host='0.0.0.0' обязателен для контейнеров.
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, '0.0.0.0', PORT)
    
    write_info_file(domain, key, status="RUNNING")
    logger.info(f"Сервер успешно запущен и слушает 0.0.0.0:{PORT}")
    
    try:
        await site.start()
        await asyncio.Future()  # run forever
    except KeyboardInterrupt:
        logger.info("Сервер остановлен (Ctrl+C)")
        write_info_file(domain, key, status="STOPPED")
    finally:
        await runner.cleanup()

if __name__ == "__main__":
    asyncio.run(main())
