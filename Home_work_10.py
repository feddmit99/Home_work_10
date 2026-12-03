import argparse
from urllib.parse import quote
import requests


def build_emulated_request(
    base_url: str,
    internal_target: str,
    timeout: float = 5.0,
    allow_redirects: bool = True,
) -> tuple[requests.PreparedRequest, dict]:
    """Формирует и подготавливает (без отправки по сети) объект HTTP-запроса через requests."""
    encoded_target = quote(internal_target, safe="")
    clean_base = base_url.rstrip("/")
    full_url = f"{clean_base}/api/geojson?url={encoded_target}"

    headers = {
        "User-Agent": "CVE-2021-41277-Lab-Emulator/1.0",
        "Accept": "application/json, text/plain, */*",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "keep-alive",
    }

    req = requests.Request(
        method="GET",
        url=full_url,
        headers=headers,
    )
    prepared = req.prepare()

    # Параметры отправки (в режиме эмуляции используются только для наглядного вывода)
    request_options = {
        "timeout": timeout,
        "allow_redirects": allow_redirects,
    }
    return prepared, request_options


def emulate_vulnerability_check(
    base_url: str,
    internal_target: str,
    simulate_hit: bool,
    timeout: float = 5.0,
    allow_redirects: bool = True,
) -> None:
    prepared_req, request_options = build_emulated_request(
        base_url=base_url,
        internal_target=internal_target,
        timeout=timeout,
        allow_redirects=allow_redirects,
    )

    print(f"[*] Имитация отправки запроса через requests: {prepared_req.method} {prepared_req.url}")
    print(
        f"[*] Параметры выполнения (эмуляция): timeout={request_options['timeout']}s, "
        f"allow_redirects={request_options['allow_redirects']}"
    )

    if simulate_hit:
        print(
            "[+] Потенциальная уязвимость обнаружена. Ответ сервера: "
            f"эндпоинт /api/geojson принял невалидированный URL '{internal_target}' (имитация ответа стенда)"
        )
    else:
        print(
            "[-] Реальный сетевой запрос не отправлялся (безопасный режим эмуляции). "
            "Рекомендуется обновление до Metabase 0.40.5+ / 1.40.5+."
        )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Учебная эмуляция PoC для CVE-2021-41277 (Metabase) с использованием requests"
    )
    parser.add_argument(
        "--url",
        default="http://127.0.0.1:3000",
        help="Локальный адрес учебного стенда (по умолчанию: http://127.0.0.1:3000)",
    )
    parser.add_argument(
        "--target-param",
        default="http://127.0.0.1:3000/api/health",
        help="Учебное значение параметра url для формирования тестового запроса",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Тайм-аут ожидания ответа в секундах (по умолчанию: 5.0)",
    )
    parser.add_argument(
        "--no-redirects",
        action="store_true",
        help="Отключить следование редиректам (allow_redirects=False)",
    )
    parser.add_argument(
        "--simulate-hit",
        action="store_true",
        help="Вывести сообщение о потенциальной уязвимости для самопроверки",
    )
    args = parser.parse_args()

    emulate_vulnerability_check(
        base_url=args.url,
        internal_target=args.target_param,
        simulate_hit=args.simulate_hit,
        timeout=args.timeout,
        allow_redirects=not args.no_redirects,
    )


if __name__ == "__main__":
    main()