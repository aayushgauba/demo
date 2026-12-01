"""Isolated SQLite Authority; bootstrap an operator, preserve normal HTTP auth."""
import asyncio
import json
import os
from pathlib import Path
import secrets
import sys

HERE = Path(__file__).resolve().parent
STATE = HERE / 'authority-state'
STATE.mkdir(exist_ok=True)
sys.path.insert(0, str(HERE / 'authority-deps'))
os.chdir(STATE)  # Never load a sibling checkout's environment files.
os.environ.update(APP_ENV='local', MODE='sqlite', SQLITE_PATH=str(STATE / 'authority.db'),
                  ISSUER='http://127.0.0.1:18751', IDP_HOST='127.0.0.1', IDP_PORT='18751',
                  LOG_LEVEL='WARNING', DB_ECHO='false')
from cryptography.fernet import Fernet

private = STATE / 'bootstrap.json'
if private.exists():
    bootstrap = json.loads(private.read_text())
else:
    bootstrap = {'client_id': 'local-copilot-operator', 'client_secret': secrets.token_urlsafe(32),
                 'encryption_key': Fernet.generate_key().decode()}
    private.write_text(json.dumps(bootstrap))
os.environ['AUTHORITY_KEY_ENC_KEY'] = bootstrap['encryption_key']


async def seed():
    from sqlmodel import SQLModel
    from auth51_authority import models
    from auth51_authority.db.database import engine, session_factory
    from auth51_authority.repositories import OrgRepo
    from auth51_authority.repositories.oauth_client_repo import OAuthClientRepo
    async with engine.begin() as conn:
        await conn.run_sync(SQLModel.metadata.create_all)
    async with session_factory() as session:
        await OrgRepo(session).upsert(org_id='org:copilot-local', display_name='Copilot Local Test')
        repo = OAuthClientRepo(session)
        if await repo.get_by_client_id(bootstrap['client_id']) is None:
            await repo.create(org_id='org:copilot-local', client_id=bootstrap['client_id'],
                              client_secret=bootstrap['client_secret'], display_name='Local bootstrap operator',
                              allowed_scopes=['manage:clients'], allowed_audiences=['local-test-resource'])
        await session.commit()
    await engine.dispose()


if __name__ == '__main__':
    asyncio.run(seed())
    import uvicorn
    uvicorn.run('auth51_authority.main:app', host=os.getenv('AUTH51_DEV_BIND_HOST', '127.0.0.1'), port=18751, log_level='warning')
