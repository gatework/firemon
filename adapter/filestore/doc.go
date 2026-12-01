// Package filestore keeps the latest configuration snapshot of each device
// in a directory, so firewalls can be queried, audited and designed on
// without contacting the device or re-parsing its configuration.
//
// Each device's meta.json publishes its identity, observation time, model,
// fingerprint and the hashes of its raw and parsed configuration files.
// Once a snapshot name acquires a management address, each subsequent
// collection must identify the same address and vendor.
// Content-addressed files remain readable while another collection replaces
// the manifest. The original raw.txt and config.json layout is also read.
// Unreferenced content is retained until an operator removes it.
package filestore
