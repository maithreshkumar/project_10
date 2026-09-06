from alembic import command
from alembic.config import Config
import uvicorn


def main() -> None:
    command.upgrade(Config("alembic.ini"), "head")
    uvicorn.run("qrypta.main:app", host="0.0.0.0", port=8000, proxy_headers=True)


if __name__ == "__main__":
    main()

