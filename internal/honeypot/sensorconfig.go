// SPDX-FileCopyrightText: The Nyktus Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package honeypot

import (
	"fmt"
	"strconv"
	"strings"
)

// sensorPorts are the ports under which the services are usually found. The
// console does not know where the sensor runs, so the entry it shows starts
// with the usual port and the operator changes it where the host needs another.
var sensorPorts = map[Service]string{
	ServiceSSH:      ":22",
	ServiceTelnet:   ":23",
	ServicePostgres: ":5432",
	ServiceLDAP:     ":389",
	// MCP has no usual port; this is a common one for an internal web service.
	ServiceMCP: ":8080",
	// The port on which mail clients sign in to send.
	ServiceSMTP: ":587",
}

// SensorConfig returns a configuration file of the sensor that runs this
// honeypot: the address of the trigger, the environment, the level of the
// log and the entry of the honeypot. triggerURL is the public address of the
// trigger, with scheme, host and port only, as the console knows it. It holds
// the secret, so it is shown only to those who may read the secret.
//
// A file with the address as http is one for development, which the sensor
// refuses otherwise, because the secret would travel in the clear. The level
// of the log is the default, written out so that the operator finds it: it
// logs for each honeypot how many connections arrived and how many sessions
// reached the trigger.
func (c Created) SensorConfig(triggerURL string) string {
	environment := `# The environment: "production" requires https for trigger_url.
environment: "production"
`
	if strings.HasPrefix(triggerURL, "http://") {
		environment = `# The environment: "development" allows http for trigger_url, which sends
# the secret in the clear. Use https and "production" outside development.
environment: "development"
`
	}
	return `# Only the user of the sensor may read this file, because it holds the
# secret: chmod 600. The sensor refuses it otherwise.
# The public address of the trigger, to which the sensor reports.
trigger_url: ` + strconv.Quote(triggerURL+"/") + `
` + environment + `# The level of the log: "info" writes once a minute, for each honeypot, how
# many connections it accepted and how many sessions reached the trigger.
log_level: "info"
# One entry for each honeypot that this sensor runs, each with its own secret.
honeypots:
` + c.SensorEntry()
}

// SensorEntry returns the entry of this honeypot for the configuration file
// of the sensor: a list item of "honeypots". It holds the secret, so it is
// shown only to those who may read the secret.
//
// Every value is quoted, so that none of them can end its line or start
// another entry. It holds neither the name nor the notes of the honeypot,
// which are inventory and have no place on the host of a sensor. The file of
// the sensor decodes it with the types of its own, and a test reads the same
// entry with the decoder of the sensor.
func (c Created) SensorEntry() string {
	return fmt.Sprintf(`- id: %s
  service: %s
%s%s  secret: %s
`, strconv.Quote(c.ID), strconv.Quote(string(c.Service)), c.listenLines(), c.serviceFields(), strconv.Quote(string(c.Secret)))
}

// listenLines returns the comment and the key for the address to listen on. A
// port without a protocol has no usual port, and one that every installation
// shares would identify it, so its entry holds an empty address that the
// sensor refuses until the operator has named the ports.
func (c Created) listenLines() string {
	if c.Service == ServiceTCP {
		return `  # The addresses and ports to listen on, one or more: the sensor answers
  # on every one of them as this honeypot, and a session names the port that
  # was reached. Fill in the empty address: the sensor does not start before,
  # because a port that every installation shares would identify the honeypot.
  # Ports below 1024 need CAP_NET_BIND_SERVICE.
  listen:
    - ""
`
	}
	return `  # Address and port to listen on. Ports below 1024 need CAP_NET_BIND_SERVICE.
  listen: ` + strconv.Quote(sensorPorts[c.Service]) + "\n"
}

// mcpFields is the frame of what an MCP honeypot presents. Its values are empty
// on purpose: the sensor has no defaults and starts only once they are filled
// in, because what every installation shares would identify the honeypot.
const mcpFields = `  # What the server calls itself and what it offers. Fill in every empty value:
  # the sensor does not start before, because values that every installation
  # shares would identify the honeypot. The description of a tool is what an AI
  # agent reads to decide whether to call it, and the response is plain text.
  mcp:
    path: ""
    server_name: ""
    server_version: ""
    tools:
      - name: ""
        description: ""
        response: ""
`

// smtpFields is the frame of what an SMTP honeypot presents. Its values are
// empty on purpose, as for MCP: the sensor has no defaults and starts only once
// they are filled in. The certificate is required, because a mail server that
// offers no TLS looks like none in use, and it comes from the operator, because
// one that the sensor made would identify it.
const smtpFields = `  # The name of the server, which its greeting and its answer to EHLO give,
  # and how a client reaches TLS: "starttls", as on ports 25 and 587, or
  # "implicit", TLS from the first byte, as on port 465. Fill in both: the
  # sensor does not start before, because a name that every installation
  # shares would identify the honeypot.
  hostname: ""
  tls_mode: ""
  # The certificate of the server and its private key, which you provide: the
  # sensor never makes one. The certificate names the hostname above in its
  # subject alternative names, which clients check. The paths are relative
  # to this file.
  tls_cert_file: ""
  tls_key_file: ""
`

// serviceFields returns the lines that a service needs besides the common ones.
// A comment holds no value of the honeypot, and the value of a field is quoted.
func (c Created) serviceFields() string {
	if c.Service == ServiceMCP {
		return mcpFields
	}
	if c.Service == ServiceSMTP {
		return smtpFields
	}
	if c.Service != ServiceSSH {
		return ""
	}
	// The name of the file has the identifier of the honeypot in it, so that the
	// entries of two honeypots in one file name two keys: a key that two
	// honeypots share would tie them together.
	return `  # The private key of the server. Create it once, without a passphrase, with
  # ssh-keygen -t ed25519 -N '' -f and the path below, and keep it: a host key
  # that changes would identify the honeypot, and one that two honeypots share
  # would tie them together. The path is relative to this file.
  host_key_file: ` + strconv.Quote("ssh_host_key_"+c.ID) + "\n"
}
