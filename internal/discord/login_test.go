package discord

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

// A throwaway 2048-bit key (PKCS#1 DER) from the Serein reference tests; it
// protects nothing.
const testQrKey = "MIIEpAIBAAKCAQEAqulaWYz4JqzZRBu0iB/HPVn0z4Qiyn+2SFMeZs07B8kELd0Gez2lnrUe4fNdjZomik6FJzUf" +
	"4BnZgT9ELglVFysyzkOd6+OmzrTaP00jkXeIkFxhe2bLMIh/iew7beRry+316TgkUu1z1R/026X3A3Rhqn5+0wCC" +
	"zvaOHULrxQLaJY9lBn3EXU/zVzlwcavntC/469RSEBM6Ir6lrg0abXUhYPgNt0KwtF6A+hPpypQdM2t9ojbSdIqX" +
	"8PqU0tI3rJYAYjZv8XHJj6xoP/ylyIR+WoIqGX+4tMCj1VaBOMu7fhEbuiooIZ/q2Ou9SxqfkHNXfMKK9nXpxLpx" +
	"HZLTbwIDAQABAoIBAA1qiPmbm8Upb1qt1BOVbwXtYE7D4BlGQjBWOf424Qng6S+SeJZHBg+5xwVUncTmU10rAb/M" +
	"p0ZnsQ+4wCje+at6bCAN5cElGyyBvNoYO5EJMZKndc2CibOzG1Pf0+Bx/FZDRTj7+7n4ws15lzaAxi2ivqHsEReO" +
	"JDaL2ycH4EsUJ8mL0snjXlIPxqrW9NM5MSBN5X7+bJdeLcHHxnMeXRuGUAueoy+jGdWZ+upRCFKGORchnPIGHM+p" +
	"IwpBKoq1C6c1sBH6K9uZQPdP4uaPKz/3rNu40sJNIVGKMVUESIWhC45Zo8hlNl3yOsBcBZ6WMRi7eAstVnYWZSwA" +
	"kBbEKkUCgYEA4wGH0oXG/wak1vGTfwJV9UBMzLlQ4avYqSVJNDPhlRX/DjMOpYuAl4EYnqSLPcDA9mGfbvurP7PL" +
	"2z9iPVZXFzpX1GvjB2CW9dvhP/FBVOI32jYXunQ+Iy3aTmAxAaaeUhQWj7qaRVS7mrCsb4vNJZEUIM70xXYGIMPG" +
	"DAums0UCgYEAwL2wUrKRSi5uXXrXMvy7t7V/T3vkLAEQlgSfdKrST7qQ5KFmZL+i39CUW5bMlw+YTXEmPy+8X3wN" +
	"Jt25PpY0GT4zKRFcACbn/FrAhdAVkZVQzhJeOHQSdCDWapiSOeJEC1HI4L2z02qB/6m2ztL+K//kI4NpnmrfPScv" +
	"W6xrnSMCgYBXuUmxkzz5ZKni3mwvUsnBAt4q5xpYez44703AvKPaJyvvYs+wLZ697YeEFvYwIQLws30XOG5PKb4H" +
	"thDSv0DcmxFB54dOXIc574S2XxbuJJWM4AZ/aVhx49BPJWEK0EayVUz6shPX4wy0lL2uRYo7kDsFCrUQcbGgi8dG" +
	"9GGxOQKBgQCvTRfM73qzxK0+upZ2WmYFvb8QNPefikxilcvN2fw05dQZDi9KHP5voI7/CpYEIvv8G5iUyb8D/Zkc" +
	"q3dr1EOIXgk8JfzOapR+8q++RTcI1YzMEOq/X9rU4nUCOMhuezw2K2mP9xpShMG+HccWL9Nbg38lScXLfxqRzU0G" +
	"jTjHjwKBgQDNb1hj/dcL/TQ9LZkK4UvrEUNhEAOWJgEn8S3xeAdglkwI6qz6W+xOgfF0ey4yPKlNXODlWrRHU1+4" +
	"MwN8DfnY+PG6ZE+8qudGsG6ML65P54KtFLt6OzHpecRZIaBJWxycsT1WBeaFqUT/zM3z6OfjErOKa87cEUpvCDJK" +
	"nxxZdg=="

// `openssl pkeyutl -encrypt` of "synthetic-qr-token.not-a-credential" to that
// key with OAEP, SHA-256 for both the label hash and MGF1.
const testQrCipher = "W0+r0ZqQAuuhdZ359Sb+bqCJzfQ/XcV5VfUq7JjpLp+5hWq9O7upV+p9dD5UEyjxLArzCGUc1WW5gKy283rmPbDQ" +
	"qjizVds4Zh57r4ENPWlEnubXrUVCA5SaDu+s8xL0LmJ9WXPE26yYwEtVxD5pnWgdxFNKvj6R9flMzypQj4wVoa0D" +
	"gDHEt0DHx99g38Jer8vyUuMJPfrTG2KYsulcwZEFyvw9BeJtenzaoCSjx8pj7gcju6e/G21bNd25e3SPGZkVY1nX" +
	"I2no3srIUm1pTl1rxTrI3P7F101miXUDryGKvuFOjXpewuRlZ03W01C5X4dEwOIPVx9E0Bjy4y3EhA=="

func testQrAuth(t *testing.T) *QrAuth {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(testQrKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509ParsePKCS1(der)
	if err != nil {
		t.Fatal(err)
	}
	return &QrAuth{key: key}
}

func TestQrDecryptOpensWebCryptoOaepAndRejectsAltered(t *testing.T) {
	auth := testQrAuth(t)
	token, err := auth.OpenToken(testQrCipher)
	if err != nil {
		t.Fatal(err)
	}
	if token != "synthetic-qr-token.not-a-credential" {
		t.Fatalf("opened %q", token)
	}
	altered := strings.Replace(testQrCipher, "W0+r", "W1+r", 1)
	if altered == testQrCipher {
		t.Fatal("test cipher unchanged")
	}
	if _, err := auth.OpenToken(altered); err == nil {
		t.Fatal("altered ciphertext opened")
	}
	if _, err := auth.OpenToken(testQrCipher[:len(testQrCipher)-8]); err == nil {
		t.Fatal("truncated ciphertext opened")
	}
	if _, err := auth.OpenToken(strings.Repeat("A", 4096)); err == nil {
		t.Fatal("oversized ciphertext opened")
	}
}

func TestParseAccountKeepsColonsAndRejectsMalformed(t *testing.T) {
	parsed, ok := parseAccount([]byte("42:0:abc123:name:with:colons"))
	if !ok || parsed.ID != 42 || parsed.Name != "name:with:colons" || parsed.Avatar != "abc123" {
		t.Fatalf("parsed %+v ok=%v", parsed, ok)
	}
	if account, ok := parseAccount([]byte("42:0::plain")); !ok || account.Avatar != "" {
		t.Fatalf("empty avatar should clear: %+v", account)
	}
	for _, bad := range []string{
		"42:0:abc",
		"0:0:abc:name",
		"abc:0:abc:name",
		"42:0:bad!avatar:name",
		"",
	} {
		if _, ok := parseAccount([]byte(bad)); ok {
			t.Fatalf("malformed payload %q accepted", bad)
		}
	}
}

func TestGrantedTokenAndMfaParsing(t *testing.T) {
	result, err := grantedToken(200, []byte(`{"token":"  \"MY.TOKEN.1234567\"  ","user_id":"1"}`))
	if err != nil || result.Token != "MY.TOKEN.1234567" {
		t.Fatalf("quoted token: %q err %v", result.Token, err)
	}
	result, err = grantedToken(200, []byte(
		`{"mfa":true,"ticket":"TICKET1","totp":true,"sms":false,"backup":false,"login_instance_id":"INST1"}`))
	if err != nil || result.Mfa == nil || result.Mfa.Ticket != "TICKET1" || !result.Mfa.Totp || result.Mfa.Sms {
		t.Fatalf("mfa parse: %+v err %v", result, err)
	}
	if _, err := grantedToken(200, []byte(`{"required_actions":["update_password"],"token":"X.Y.Z"}`)); err != ErrRequiredAction {
		t.Fatalf("required action: %v", err)
	}
	if _, err := grantedToken(200, []byte(`{"mfa":false,"ticket":"X"}`)); err != ErrProtocol {
		t.Fatalf("mfa-less ticket accepted: %v", err)
	}
}

func TestClassifyMapsRefusalsToFixedLabels(t *testing.T) {
	cases := []struct {
		body string
		want error
	}{
		{`{"code":60008}`, ErrInvalidCode},
		{`{"code":60006}`, ErrTicketExpired},
		{`{"suspended_user_token":true}`, ErrRestricted},
		{`{"errors":{"login":{"_errors":[{"code":"ACCOUNT_LOGIN_VERIFICATION_EMAIL"}]}}}`, ErrNewLocation},
		{`{"errors":{"password":{"_errors":[{"code":"INVALID_LOGIN_FORM"}]}}}`, ErrInvalidLogin},
	}
	for _, tc := range cases {
		if got := classify(400, []byte(tc.body)); got != tc.want {
			t.Fatalf("classify(%s): got %v want %v", tc.body, got, tc.want)
		}
	}
	limited := classify(429, []byte(`{"retry_after":12.4}`))
	if wait := LoginRateLimitWait(limited); wait != 13*time.Second {
		t.Fatalf("rate limit wait %v", wait)
	}
}

func TestCaptchaAskedByFieldPresence(t *testing.T) {
	if !captchaAsked(400, []byte(`{"captcha_key":["stub"],"captcha_sitekey":"site-key"}`)) {
		t.Fatal("captcha answer not detected")
	}
	if captchaAsked(200, []byte(`{"captcha_key":["stub"],"captcha_sitekey":"site-key"}`)) {
		t.Fatal("success answer read as captcha")
	}
	if captchaAsked(400, []byte(`{"token":"stub"}`)) {
		t.Fatal("plain refusal read as captcha")
	}
}
