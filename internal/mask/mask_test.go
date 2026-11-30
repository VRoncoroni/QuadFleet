package mask

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestText(t *testing.T) {
	cases := map[string]string{
		"Environment=DB_PASSWORD=hunter2 MODE=prod":  "Environment=DB_PASSWORD=" + Placeholder + " MODE=prod",
		`Environment="API_TOKEN=abc def" MODE=1`:     `Environment="API_TOKEN=` + Placeholder + ` def" MODE=1`,
		"podman run --env API_TOKEN=s3cr3t --name x": "podman run --env API_TOKEN=" + Placeholder + " --name x",
		"SECRET='a b c'":                  "SECRET='" + Placeholder + "'",
		"Image=docker.io/library/caddy":   "Image=docker.io/library/caddy",
		"PublishPort=8080:80":             "PublishPort=8080:80",
		"AWS_SECRET_ACCESS_KEY=xyz":       "AWS_SECRET_ACCESS_KEY=" + Placeholder,
		"line1\nREDIS_PASSWORD=pw\nline3": "line1\nREDIS_PASSWORD=" + Placeholder + "\nline3",
	}
	for in, want := range cases {
		if got := Text(in); got != want {
			t.Errorf("Text(%q)\n got  %q\n want %q", in, got, want)
		}
	}
}

func TestJSON(t *testing.T) {
	raw := json.RawMessage(`[{"Config":{"Env":["PATH=/usr/bin","DB_PASSWORD=hunter2"],"CreateCommand":["podman","--env","API_TOKEN=x"]},"password":"p","Name":"c"}]`)
	out := string(JSON(raw))
	for _, secret := range []string{"hunter2", "API_TOKEN=x", `"p"`} {
		if strings.Contains(out, secret) {
			t.Errorf("secret %q leaked: %s", secret, out)
		}
	}
	if !strings.Contains(out, "PATH=/usr/bin") || !strings.Contains(out, `"Name":"c"`) {
		t.Errorf("non-secret values altered: %s", out)
	}
	if string(JSON(json.RawMessage("not json"))) != "not json" {
		t.Error("invalid JSON should be returned unchanged")
	}
}

func TestMap(t *testing.T) {
	m := Map(map[string]string{"Environment": "TOKEN=1 A=2", "Id": "x.service"})
	if m["Environment"] != "TOKEN="+Placeholder+" A=2" || m["Id"] != "x.service" {
		t.Fatalf("unexpected %v", m)
	}
}
