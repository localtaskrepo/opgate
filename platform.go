package main

// Platform seams. Everything macOS-specific sits in files Go builds only on macOS (*_darwin.go; plain Unix code in
// *_unix.go); a port to another system adds its own files with these functions, and the rest of opgate stays as
// it is. `GOOS=<os> go build -gcflags=-e .` lists what a port still lacks.
//
//	procInfo        procinfo_darwin.go     procInfo(pid) (proc, ppid, ok): executable, name, start, folder from the
//	                                       kernel; peerPID(conn): the pid at the other end of the request socket
//	secretBox       secretbox_darwin.go    newSecretBox() blobStore: private values agents can't read (token, Web
//	                                       Push key, settings, the local vault's key); secretBoxWaiting/Locked/
//	                                       LockedErr: why it can't be read now; secretBoxStart/Snapshot/
//	                                       Last/Of/Tidy: handover
//	presence        presence_darwin.go     ownerAtMac(maxIdle): someone is at the computer (mode auto)
//	serviceManager  service_darwin.go      serviceHint(): how to check and start the service
//	listener        listener_unix.go       listenRequests, dialRequests, requestsUp: the request API's endpoint
//	opPath          oppath_darwin.go       defaultRealOp, defaultUpstreamAgent(), defaultAuditLog()
//	commands        commands_darwin.go     platformCommand: bootstrap, handover, keychain-check (macOS only)
//	handover        handover_darwin.go     checkHandoverPeer: the new build asking for the keychain store
//	procGroup       procgroup_unix.go      killGroupOnCancel(cmd): a timed-out command dies with its children;
//	                                       stopProcess(pid): Stop on an activity page
