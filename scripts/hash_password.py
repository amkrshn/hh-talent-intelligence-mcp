import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.security import hash_password

if __name__ == "__main__":
    first = getpass.getpass("Новый пароль MCP (минимум 12 символов): ")
    second = getpass.getpass("Повторите пароль: ")
    if first != second:
        raise SystemExit("Пароли не совпадают")
    print(hash_password(first))
