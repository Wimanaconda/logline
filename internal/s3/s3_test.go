// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package s3

import (
	"net/http"
	"testing"
	"time"
)

// TestSignVector is the GET Object example of the AWS Signature Version
// 4 documentation: the one signature everyone's implementation must
// reproduce.
func TestSignVector(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	req.Header.Set("Range", "bytes=0-9")
	Sign(req, "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", emptyHash, time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC))
	want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	if got := req.Header.Get("Authorization"); got != want {
		t.Errorf("authorization:\n got %s\nwant %s", got, want)
	}
}

func TestEscape(t *testing.T) {
	for in, want := range map[string]string{"a b": "a%20b", "x/y": "x%2Fy", "~._-": "~._-", "ü": "%C3%BC", "a+b*c": "a%2Bb%2Ac"} {
		if got := escape(in); got != want {
			t.Errorf("escape(%q) = %q, want %q", in, got, want)
		}
	}
	if got := escapePath("/bucket/logline-1/clickhouse/data/a b.bin"); got != "/bucket/logline-1/clickhouse/data/a%20b.bin" {
		t.Errorf("escapePath: %s", got)
	}
}

func TestConfig(t *testing.T) {
	ok := Config{Bucket: "backups", AccessKey: "a", SecretKey: "s"}
	if err := ok.Validate(); err != nil {
		t.Error(err)
	}
	if ok.endpoint() != "https://s3.us-east-1.amazonaws.com" || ok.Location() != "s3://backups" || ok.Key("x.tar.gz") != "x.tar.gz" {
		t.Errorf("defaults: %s %s %s", ok.endpoint(), ok.Location(), ok.Key("x.tar.gz"))
	}
	withPrefix := Config{Bucket: "b", Prefix: "/hosts/one/", Endpoint: "http://10.0.0.5:9000/", Region: "eu-west-1", AccessKey: "a", SecretKey: "s"}
	if withPrefix.Location() != "s3://b/hosts/one" || withPrefix.Key("n") != "hosts/one/n" || withPrefix.endpoint() != "http://10.0.0.5:9000" {
		t.Errorf("prefix: %s %s %s", withPrefix.Location(), withPrefix.Key("n"), withPrefix.endpoint())
	}
	for _, bad := range []Config{
		{Bucket: "B", AccessKey: "a", SecretKey: "s"},
		{Bucket: "ok", AccessKey: "a"},
		{Bucket: "ok", AccessKey: "a", SecretKey: "s", Endpoint: "10.0.0.5:9000"},
		{Bucket: "ok", AccessKey: "a", SecretKey: "s", Endpoint: "https://host/path"},
		{Bucket: "ok", AccessKey: "a", SecretKey: "s", Endpoint: "ftp://host"},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
