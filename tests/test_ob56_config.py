"""OB56 regression checks (source-level; importing app starts schedulers).

OB56 rotated the game-API AES key/IV and ReleaseVersion. The old OB55
values get HTTP 503/500 from GetPlayerPersonalShow, so lookups failed
even with valid JWTs.
"""
import base64
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(__file__))
SOURCE = open(os.path.join(ROOT, "app.py"), encoding="utf-8").read()


class TestOb56Config(unittest.TestCase):
    def test_release_version_defaults_ob56(self):
        assert 'os.getenv("RELEASE_VERSION", "OB56")' in SOURCE

    def test_main_key_iv_are_ob56_values(self):
        assert "ND4hP0RNRio0VSs6VCQuNA==" in SOURCE
        assert "dHJ1MSplTiF0SUMuYn1qfg==" in SOURCE
        assert base64.b64decode("ND4hP0RNRio0VSs6VCQuNA==") != b"Yg&tc%DEuh6%Zc^8"

    def test_no_old_ob55_key_or_tls_off(self):
        assert "WWcmdGMlREV1aDYlWmNeOA==" not in SOURCE
        assert "Nm95WkRyMjJFM3ljaGpNJQ==" not in SOURCE
        assert "verify=False" not in SOURCE


if __name__ == "__main__":
    unittest.main()
