// Package yamlfile reads the operator inventory from a YAML file: which
// firewalls exist, which HA cluster and snapshot each belongs to, and which
// networks each protects behind which zone. It is the local implementation
// of the protected-network source; a production deployment can provide
// the same data from a database instead.
//
//	firewalls:
//	  - name: LAB-EDGE01
//	    cluster: LAB-EDGE
//	    snapshot: LAB-EDGE01
//	    protected:
//	      - zone: INSIDE
//	        networks: [10.50.0.0/16]
//	        exclude: [10.50.255.0/24]
package yamlfile
