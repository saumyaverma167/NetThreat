import os, tempfile, unittest
import auth
from flask import Flask

class AuthTest(unittest.TestCase):
    def setUp(self):
        auth.DB = os.path.join(tempfile.mkdtemp(), "t.db")
        auth.failures.clear()
        app = Flask(__name__)
        auth.init(app)
        auth.add_user("tester", "test-password-1")  # temporary test account
        self.c = app.test_client()

    def login(self, password):
        self.c.get("/login")
        with self.c.session_transaction() as s:
            token = s["csrf"]
        return self.c.post("/login", data={"username": "tester", "password": password, "csrf": token})

    def test_password_is_hashed(self):
        self.assertNotIn("test-password-1", auth.query("SELECT password FROM users")[0][0])

    def test_good_and_bad_login(self):
        self.assertIn(b"Invalid username or password", self.login("wrong").data)
        self.assertEqual(self.login("test-password-1").status_code, 302)

    def signup(self, name, confirm="new-password-1"):
        self.c.get("/signup")
        with self.c.session_transaction() as s:
            token = s["csrf"]
        return self.c.post("/signup", data={"username": name, "password": "new-password-1",
                                            "confirm": confirm, "csrf": token})

    def test_signup(self):
        self.assertIn(b"already taken", self.signup("tester").data)
        self.assertIn(b"do not match", self.signup("newuser", "different-1").data)
        self.assertEqual(self.signup("newuser").status_code, 302)

    def test_lockout(self):
        for _ in range(5): self.login("wrong")
        self.assertEqual(self.login("test-password-1").status_code, 429)

if __name__ == "__main__":
    unittest.main()
