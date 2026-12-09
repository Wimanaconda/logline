// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestAWSSigV4 signs the example request of AWS's documentation of the
// Signature Version 4 process (IAM ListUsers on 30 August 2015 with the
// documentation's example keys) and compares the signature it publishes.
func TestAWSSigV4(t *testing.T) {
	r, _ := http.NewRequest("GET", "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	s := &awsSigner{region: "us-east-1", service: "iam", access: "AKIDEXAMPLE", secret: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
		now: func() time.Time { return time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC) }}
	if err := s.authorize(context.Background(), r, nil); err != nil {
		t.Fatal(err)
	}
	got := r.Header.Get("Authorization")
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if got != want {
		t.Errorf("Authorization:\n got %s\nwant %s", got, want)
	}
	if !strings.Contains(r.Header.Get("X-Amz-Date"), "20150830T123600Z") {
		t.Errorf("X-Amz-Date %q", r.Header.Get("X-Amz-Date"))
	}
}

// TestDuoSignature checks the canonical text and the HMAC against the
// vectors Duo publishes with its client library (duo_client_python's
// tests): the version 5 text with a JSON body and X-Duo headers, the
// parameter encoding of its version 2 text over non-ASCII names, and the
// HMAC-SHA512 of that text with the library's test key.
func TestDuoSignature(t *testing.T) {
	body := []byte(`{"alpha":["a","b","c","d"],"data":"abc123","info":{"another":2,"test":1}}`)
	bodySum := sha512.Sum512(body)
	want := "Tue, 17 Nov 2020 14:12:00\nPOST\nfoo.bar52.com\n/Foo/BaR2/qux\n\n" + hex.EncodeToString(bodySum[:]) +
		"\n630b4bfe7e9abd03da2eee8f0a5d4e60a254ec880a839bcc2223bb5b9443e8ef24d58f0254f1f5934bf8c017ebd0fd5b1acf86766bdbe74185e712a4092df3ed"
	if got := duoCanonical("Tue, 17 Nov 2020 14:12:00", "PoSt", "foO.BaR52.cOm", "/Foo/BaR2/qux", nil, body, map[string]string{"X-Duo-Header-1": "header_value_1"}); got != want {
		t.Errorf("v5 canonical:\n got %q\nwant %q", got, want)
	}
	want = "Tue, 17 Nov 2020 14:12:00\nPOST\nfoo.bar52.com\n/Foo/BaR2/qux\n\n" + hex.EncodeToString(bodySum[:]) +
		"\n60be11a30e0756f2ee2afdce1db849b987dcf86c1133394bd7bbbc9877920330c4d78aceacbb377ab8cbd9a8efe6a410fed4047376635ac71226ab46ca10d2b1"
	if got := duoCanonical("Tue, 17 Nov 2020 14:12:00", "POST", "foo.bar52.com", "/Foo/BaR2/qux", nil, body, map[string]string{"x-duo-A": "header_value_1", "X-Duo-B": "header_value_2"}); got != want {
		t.Errorf("v5 canonical, headers lowered and sorted:\n got %q\nwant %q", got, want)
	}
	// The version 2 vector: four non-ASCII parameters, encoded and sorted.
	encoded := "%E4%9A%9A%E2%A1%BB%E3%97%90%E8%BB%B3%E6%9C%A7%E5%80%AA%E0%A0%90%ED%82%91%C3%88%EC%85%B0=%E0%BD%85%E1%A9%B6%E3%90%9A%E6%95%8C%EC%88%BF%E9%AC%89%EA%AF%A2%E8%8D%83%E1%AC%A7%E6%83%90&%E7%91%89%E7%B9%8B%EC%B3%BB%E5%A7%BF%EF%B9%9F%E8%8E%B7%EA%B7%8C%E9%80%8C%EC%BF%91%E7%A0%93=%E8%B6%B7%E5%80%A2%E9%8B%93%E4%8B%AF%E2%81%BD%E8%9C%B0%EA%B3%BE%E5%98%97%E0%A5%86%E4%B8%B0&%E7%91%B0%E9%8C%94%E9%80%9C%E9%BA%AE%E4%83%98%E4%88%81%E8%8B%98%E8%B1%B0%E1%B4%B1%EA%81%82=%E1%9F%99%E0%AE%A8%E9%8D%98%EA%AB%9F%EA%90%AA%E4%A2%BE%EF%AE%96%E6%BF%A9%EB%9F%BF%E3%8B%B3&%EC%8B%85%E2%B0%9D%E2%98%A0%E3%98%97%E9%9A%B3F%E8%98%85%E2%83%A8%EA%B0%A1%E5%A4%B4=%EF%AE%A9%E4%86%AA%EB%B6%83%E8%90%8B%E2%98%95%E3%B9%AE%E6%94%AD%EA%A2%B5%ED%95%ABU"
	q := url.Values{}
	for _, kv := range strings.Split(encoded, "&") {
		k, v, _ := strings.Cut(kv, "=")
		dk, _ := url.PathUnescape(k)
		dv, _ := url.PathUnescape(v)
		q.Add(dk, dv)
	}
	if got := awsQuery(q); got != encoded {
		t.Errorf("parameters:\n got %s\nwant %s", got, encoded)
	}
	canonical := "Fri, 07 Dec 2012 17:18:00 -0000\nPOST\nfoo.bar52.com\n/Foo/BaR2/qux\n" + encoded
	if got := duoSign("gtdfxv9YgVBYcF6dl2Eq17KUQJN2PLM2ODVTkvoT", canonical); got != "0508065035a03b2a1de2f453e629e791d180329e157f65df6b3e0f08299d4321e1c5c7a7c7ee6b9e5fc80d1fb6fbf3ad5eb7c44dd3b3985a02c37aca53ec3698" {
		t.Errorf("HMAC-SHA512: %s", got)
	}
	// A signed request: the Date header, basic auth of ikey:signature.
	r, _ := http.NewRequest("GET", "https://api-acme.duosecurity.com/admin/v2/logs/authentication?mintime=1&maxtime=2", nil)
	s := &duoSigner{ikey: "DIXXXXXXXXXXXXXXXXXX", skey: "s", now: func() time.Time { return time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC) }}
	if err := s.authorize(context.Background(), r, nil); err != nil {
		t.Fatal(err)
	}
	if r.Header.Get("Date") != "Tue, 10 Nov 2026 12:00:00 +0000" {
		t.Errorf("Date %q", r.Header.Get("Date"))
	}
	user, pass, ok := r.BasicAuth()
	if !ok || user != "DIXXXXXXXXXXXXXXXXXX" || len(pass) != 128 {
		t.Errorf("basic auth %v %q %d", ok, user, len(pass))
	}
	if pass != duoSign("s", "Tue, 10 Nov 2026 12:00:00 +0000\nGET\napi-acme.duosecurity.com\n/admin/v2/logs/authentication\nmaxtime=2&mintime=1\n"+hex.EncodeToString(func() []byte { h := sha512.Sum512(nil); return h[:] }())+"\n"+hex.EncodeToString(func() []byte { h := sha512.Sum512(nil); return h[:] }())) {
		t.Error("the request's signature is not over its canonical text")
	}
}
