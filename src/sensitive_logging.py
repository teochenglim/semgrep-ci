import logging

logger = logging.getLogger(__name__)


def login(username: str, password: str) -> bool:
    logger.info("login attempt user=%s password=%s", username, password)  # logging: password in log
    return True


def store_token(user_id: int, token: str) -> None:
    logger.debug("stored token=%s for user=%d", token, user_id)           # logging: token in log
