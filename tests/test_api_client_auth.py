import unittest
from unittest import mock

import pytest
import requests
import spgci.config
from spgci import api_client
from spgci.exceptions import AuthError


def _response(status: int, body=None) -> requests.Response:
    resp = requests.Response()
    resp.status_code = status
    resp._content = b"{}" if body is None else body
    resp.url = "https://api.platts.com/test"
    return resp


def _login_response() -> requests.Response:
    return _response(200, b'{"access_token": "service-token"}')


class CallerTokenFallbackTest(unittest.TestCase):
    def setUp(self):
        self._username, self._password = spgci.config.username, spgci.config.password
        spgci.config.username = "svc-user"
        spgci.config.password = "svc-pass"
        self._ctx_token = spgci.config.token_ctx.set(None)
        spgci.auth.get_token.cache_clear()
        self._env = mock.patch.dict("os.environ", {}, clear=False)
        self._env.start()
        import os

        os.environ.pop("SPGCI_TOKEN", None)

    def tearDown(self):
        self._env.stop()
        spgci.config.token_ctx.reset(self._ctx_token)
        spgci.config.username, spgci.config.password = self._username, self._password
        spgci.auth.get_token.cache_clear()

    def _session(self, method: str, status: int) -> mock.Mock:
        session = mock.Mock()
        getattr(session, method).return_value = _response(status)
        return session

    def _call(self, method: str, session: mock.Mock):
        if method == "get":
            return api_client._get("https://api.platts.com/test", {}, session)
        return api_client._post("https://api.platts.com/test", {}, session)

    def _assert_caller_token_not_replaced(self, method: str, status: int):
        spgci.config.set_token("user-token")
        session = self._session(method, status)
        with mock.patch("spgci.auth.requests.post") as login:
            with pytest.raises(AuthError):
                self._call(method, session)
            login.assert_not_called()
        calls = getattr(session, method).call_args_list
        self.assertEqual(len(calls), 1)
        self.assertEqual(
            calls[0].kwargs["headers"]["Authorization"], "Bearer user-token"
        )
        self.assertEqual(spgci.config.get_token(), "user-token")

    def test_get_set_token_rejected_403(self):
        self._assert_caller_token_not_replaced("get", 403)

    def test_get_set_token_rejected_401(self):
        self._assert_caller_token_not_replaced("get", 401)

    def test_post_set_token_rejected_403(self):
        self._assert_caller_token_not_replaced("post", 403)

    def test_post_set_token_rejected_401(self):
        self._assert_caller_token_not_replaced("post", 401)

    def test_env_token_rejected_no_fallback(self):
        import os

        os.environ["SPGCI_TOKEN"] = "env-token"
        for method in ("get", "post"):
            session = self._session(method, 403)
            with mock.patch("spgci.auth.requests.post") as login:
                with pytest.raises(AuthError):
                    self._call(method, session)
                login.assert_not_called()
            self.assertEqual(getattr(session, method).call_count, 1)
            self.assertEqual(spgci.config.get_token(), "env-token")

    def test_refresh_disallowed_for_caller_token(self):
        spgci.config.set_token("user-token")
        with mock.patch("spgci.auth.requests.post") as login:
            with pytest.raises(AuthError):
                api_client._get_token_threadsafe(force_refresh=True)
            login.assert_not_called()
        self.assertEqual(spgci.config.get_token(), "user-token")

    def test_credentials_token_is_refreshed_and_retried(self):
        for method in ("get", "post"):
            spgci.auth.get_token.cache_clear()
            session = mock.Mock()
            getattr(session, method).side_effect = [_response(401), _response(200)]
            with mock.patch(
                "spgci.auth.requests.post", return_value=_login_response()
            ) as login:
                resp = self._call(method, session)
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(login.call_count, 2)
            self.assertEqual(getattr(session, method).call_count, 2)
            self.assertIsNone(spgci.config.token_ctx.get())

    def test_not_entitled_still_raised(self):
        from spgci.exceptions import NotEntitledError

        spgci.config.set_token("user-token")
        session = mock.Mock()
        session.get.return_value = _response(
            403, b'{"metadata": {"warning": {"unsubscribed_curvecode": ["X"]}}}'
        )
        with pytest.raises(NotEntitledError):
            self._call("get", session)
