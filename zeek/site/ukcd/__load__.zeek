##! UK Cyber Defence Zeek sensor scripts.
##!
##! Loaded by ukcd-local.zeek. Each script can be tuned with redefs in
##! /opt/zeek/etc/zeek-pinode/node-config.zeek, which zeek-pinode-configure
##! generates from the node's configuration.

@load ./main
@load ./log-extensions
@load ./wazuh-logs
@load ./scan
@load ./dns-tunnelling
@load ./intel
@load ./ics
@load ./services
@load ./protocols
@load-sigs ./mining
