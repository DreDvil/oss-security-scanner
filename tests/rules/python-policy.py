"""Parser fixtures only. No clients or loggers are invoked."""


def example(requests, httpx, logger, logging, endpoint, access_token, password, redact):
    # ruleid: atlas.python.require-tls-verification
    requests.get(endpoint, verify=False)
    # ruleid: atlas.python.require-tls-verification
    httpx.Client(verify=False)
    # ok: atlas.python.require-tls-verification
    requests.get(endpoint, verify=True)
    # ok: atlas.python.require-tls-verification
    requests.get(endpoint, verify="/etc/ssl/company.pem")
    # ruleid: atlas.python.review-sensitive-log
    logger.debug("Token %s", access_token)
    # ruleid: atlas.python.review-sensitive-log
    logging.info(password)
    # ok: atlas.python.review-sensitive-log
    logger.debug("Token %s", redact(access_token))
