// Package netconnector connects firemon to devices through
// github.com/gatework/net-connector.
//
// A Client reads running configurations and lends deployment sessions for
// one Hillstone or PAN-OS device. Hillstone commands are sent one at a time
// and saved after verification. PAN-OS receives the reviewed batch in one
// native commit operation, which also confirms persistence. Dialogues and success evidence belong to the
// net-connector drivers.
package netconnector
