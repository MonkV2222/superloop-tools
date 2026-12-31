pkg_superloop_test_support_rust = files(
  'src/lib.rs',
  'src/tests.rs',
)
pkg_superloop_test_support_prose = files('README.md')
pkg_superloop_test_support_toml = []
pkg_superloop_test_support_install = []
pkg_superloop_test_support_excluded_rust = []
pkg_superloop_test_support_excluded_prose = []
pkg_superloop_test_support_excluded_toml = []
pkg_superloop_test_support_sync_outputs = []

dependency_ledger += ['''
{"kind":"package","name":"superloop-test-support","manifest":"packages/superloop-test-support/Cargo.toml","tier":0,"release_group":"test-support","version_authority":"packages/superloop-test-support/Cargo.toml"}
{"kind":"external-program","identity":"external:/bin/dd","selector":"/bin/dd","contract":"Copy bytes directly to one output file on macOS, truncating an existing file in place","callers":["superloop-test-support"]}
{"kind":"call","site":"packages/superloop-test-support/src/lib.rs:\"/bin/dd\"#1","caller":"superloop-test-support","owner":"SUPERLOOPTESTSUPPORT","selector":"\"/bin/dd\"","callee":"external:/bin/dd","lookup":"configured-external","contract":"Copy staged bytes on macOS without reflinks or target-directory redirection; wait for the writer and verify bytes, mode and identity"}
{"kind":"call","site":"packages/superloop-test-support/src/lib.rs:\"/usr/bin/cp\"#1","caller":"superloop-test-support","owner":"SUPERLOOPTESTSUPPORT","selector":"\"/usr/bin/cp\"","callee":"external:/usr/bin/cp","lookup":"configured-external","contract":"Copy staged bytes to the fixture destination without reflinks or target-directory redirection; wait for the writer and verify bytes, mode and identity"}
{"kind":"call","site":"packages/superloop-test-support/src/tests.rs:\"/bin/sleep\"#1","caller":"superloop-test-support","owner":"SUPERLOOPTESTSUPPORT","selector":"\"/bin/sleep\"","callee":"external:/bin/sleep","lookup":"test-executable","contract":"Hold an inherited writable staging or control descriptor until explicitly killed and reaped"}
{"kind":"call","site":"packages/superloop-test-support/src/tests.rs:& published#1","caller":"superloop-test-support","owner":"SUPERLOOPTESTSUPPORT","selector":"& published","callee":"external:test-support-published-fixture","lookup":"test-executable","contract":"Execute the newly published script while the separate staging writer remains held"}
{"kind":"call","site":"packages/superloop-test-support/src/tests.rs:& control#1","caller":"superloop-test-support","owner":"SUPERLOOPTESTSUPPORT","selector":"& control","callee":"external:test-support-published-fixture","lookup":"test-executable","contract":"Check execution of the writable control script while the writer is held, expecting ETXTBSY on Linux and success on macOS"}
{"kind":"call","site":"packages/superloop-test-support/src/tests.rs:& control#2","caller":"superloop-test-support","owner":"SUPERLOOPTESTSUPPORT","selector":"& control","callee":"external:test-support-published-fixture","lookup":"test-executable","contract":"Execute the same control image after its writer has been reaped"}
''']
