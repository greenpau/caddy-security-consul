// Copyright 2026 Paul Greenberg greenpau@outlook.com
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package caddyfileutil

import (
	"reflect"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

func TestParseNamedBlocks(t *testing.T) {
	for _, test := range []struct {
		name, input, wantError string
		want                   [][]string
	}{
		{name: "bare", input: "example"},
		{name: "empty block", input: "example {\n}"},
		{name: "flat arguments", input: "example {\n prefix \"one two\"\n timeout 5s\n}", want: [][]string{{"prefix", "one two"}, {"timeout", "5s"}}},
		{name: "missing name", input: "", wantError: "wrong argument count"},
		{name: "extra name argument", input: "example another", wantError: "wrong argument count"},
		{name: "quoted opening brace", input: "example\n\"{\"\n", wantError: "expected unquoted"},
		{name: "nested", input: "example {\n prefix value {\n extra nested\n }\n}", wantError: "nested"},
		{name: "blank argument", input: "example {\n prefix \"\"\n}", wantError: "invalid"},
		{name: "unclosed", input: "example {\n prefix value\n", wantError: "unterminated"},
	} {
		t.Run(test.name, func(t *testing.T) {
			name, got, err := Parse(caddyfile.NewTestDispenser(test.input), "test backend")
			if test.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantError) {
					t.Fatalf("bad declaration returned %v, want %q", err, test.wantError)
				}
				return
			}
			if err != nil || name != "example" || !reflect.DeepEqual(got, test.want) {
				t.Fatalf("parse = %q, %v, %v", name, got, err)
			}
		})
	}
}
