package nodecontroller

import (
	"context"
	"database/sql"
	"testing"

	userapp "github.com/rebeccapanel/rebecca/internal/app/user"
	_ "modernc.org/sqlite"
)

func TestSSHRuntimeLegacyPassword(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(`
CREATE TABLE users (id INTEGER, username TEXT, credential_key TEXT, ip_limit INTEGER, status TEXT, service_id INTEGER);
CREATE TABLE user_credentials (id INTEGER, user_id INTEGER, type TEXT, settings TEXT);
INSERT INTO users VALUES
	(1, 'legacy', NULL, 0, 'active', 2),
	(2, 'native', '0123456789abcdef0123456789abcdef', 0, 'active', 2),
	(3, 'expired', NULL, 0, 'expired', 2),
	(4, 'default', '0123456789abcdef0123456789abcdef', 0, 'active', 2);
INSERT INTO user_credentials VALUES
	(1, 1, 'ssh', '{"password":" old-password "}'),
	(2, 2, 'ssh', '{"password":"operator-defined"}');
`)
	if err != nil {
		t.Fatal(err)
	}
	users, err := (Repository{db: db}).sshUsersForServices(context.Background(), []int64{2})
	if err != nil {
		t.Fatal(err)
	}
	native, err := userapp.SSHPasswordFromCredentialKey("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 3 || users[0].Password != " old-password " || users[1].Password != "operator-defined" || users[2].Password != native {
		t.Fatal("expected legacy password and unchanged native authentication")
	}
}
