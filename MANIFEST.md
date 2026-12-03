<!--
Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
Intelligence (IL²). All rights reserved. Patent pending.
Licensed under the IL² Evaluation License v1.1 (see LICENSE).
Evaluation use only. No production use. No AI/ML training.
Commercial licensing: mysterysmaster16@gmail.com
-->

# Core stage manifest — 168 files staged from the live tree
# Upstream baseline: sealed 320-file zip 7ef5b1ee4db6b3e38ee0e9d1bff69d1b58b24ea823922868acc8732ce2837571
# Auditor-fix files (il2_auditor.py, il2_fleet.py, il2_auditor_trust_boundary.md) carry live hashes: the sealed
# 320 manifest predates the fix (see pilot/auditor_fix_record.md).
# Format: <sha256>  <relpath>  # <provenance>
d069c13d179d0d438cce536884442b94a7df5ea56345727571213cb063d757e2  dsse_test_helpers.py  # new addition, no 320-manifest entry
515dfe060a90ab27a85a2461b5b621d8d8315c9d5b57af3e642221ade0280d16  fleet_rekor_dsse_spec.md  # matches sealed 320 manifest
af4ac51a94eb7c316ec6cc4f9e98bc9a1a5a9d14869d0a8d7b8cc9de1d9762a9  fleet_release_gate_spec.md  # matches sealed 320 manifest
e077fc4edc8d9f2bca521de3a757a3a2e34702a881e2bceb897d6bd7b1a3823c  fleet_signed_reports_provenance_spec.md  # matches sealed 320 manifest
b47febac998bdcf353e6973361faf1843519adf33b71bf14131207496acfe33e  fleet_super_checkpoint_spec.md  # matches sealed 320 manifest
cd314fbae5de9f299e2fef0fe340ae809e60a020452e95c5b2b85ccff330e419  fleet_trust_bundle_spec.md  # matches sealed 320 manifest
81a1fd9890489b84921c292302d30fd4d2245250581c26e9ce206de0e5e2b722  il2_anchoring.py  # matches sealed 320 manifest
442d68bc96fa99289e46b913bd216356dffa4168d274d41d39b83546a442a1e0  il2_attestations.py  # matches sealed 320 manifest
a8ef7257a5eebf15067e2daa0d0745e1f19cbdd21956ce71fccf8d5b91e091cb  il2_auditor.py  # auditor-fix live hash (differs from sealed 320 manifest by design)
603b534b334cc6445a58e9b3d7a47607f8487075055d85ac248d3a2a79ad360c  il2_auditor_trust_boundary.md  # auditor-fix live hash (differs from sealed 320 manifest by design)
a257b2433f4cfa48c4137b4e5a815e0b3743e56bd3088aeca5db380a2c793f75  il2_containment.py  # matches sealed 320 manifest
efb1d882953b6f7dff28cf310b01877b91a909bcb2710b1e475f7e6626194028  il2_crypto.py  # matches sealed 320 manifest
a71818ed54d7f9beb3066457261d88c2a5dc40c9fd1c99e22c37eb967c37d4a4  il2_fleet.py  # auditor-fix live hash (differs from sealed 320 manifest by design)
c7bda8b540638322e5e91b12783af734fcdf8401530b3cf8b94370009c0c1380  il2_jurisdiction.py  # matches sealed 320 manifest
1b50a1da97b7d4cd4a9186b7c473a8fb194a46d4e3ddb51192df4211321b14c2  il2_operator_failure.py  # matches sealed 320 manifest
3a107d8a1883cbab67b465a261fb72da3bc8637f7eb60265ded43a20a9b98a11  il2_overrides.py  # matches sealed 320 manifest
cdb6d4ebc586749e915bb9d18e9650d04ab7fab8725fe0a4c4a8dee1282d69d5  il2_scope.py  # matches sealed 320 manifest
06dfa9ac8de831bdc5fd6b0dcc7f904617b5ffef5cdb307c9a7c7478712730ec  il2_sidecar_rs/.cargo/config.toml  # matches sealed 320 manifest
112455d2de7af0f3ef8d62c028915050366764f987dd6f64dd460fdf2f5395e8  il2_sidecar_rs/Cargo.lock  # matches sealed 320 manifest
83ff65dfab4b1816e16a8e71615619eb13106f4605a633699002ede6b1263f99  il2_sidecar_rs/Cargo.toml  # staged-copy edit (kernel drop: doc comments); live hash 421002cd6e0ff2e8096c8f89b6eb16581db6186b6a0e97a5f238f108d7bf40af; license LicenseRef-IL2-Evaluation-1.0 (v0.1.1)
57462adcb5e0d40d47a2970fc6b1d5a798bb15ef45bb33ea199e522451c89a18  il2_sidecar_rs/README.md  # staged-copy edit (kernel drop: prose + kernel section + test count + line-107 status fix); live hash 631cc155a6afce40718d8be9382d1fc2dc76fbf101d5bb997bb7f16e22099941
57791ab65a86febe1911ea28be8bd53ece93f333a877dd1029b285ae4f6abfff  il2_sidecar_rs/build.rs  # matches sealed 320 manifest
6d7ab20b39ab4764c60ca4cdd7eb1552bd4a510a56e2399362443c816ca3d27a  il2_sidecar_rs/examples/of_parity.rs  # matches sealed 320 manifest
575e2ee47b3fcb36962947b5602850a62c471dbe08600b8a25abb4a7060f63e9  il2_sidecar_rs/live-fixtures/rekor_mock.py  # staged-copy edit (synthetic-mock header label + standalone sys.path fix); live hash edfce2fab0c444a9e0f1310caa8df0f9e445bf4d9a8d27fd659076dcc4c23742
4387336addb09b311958fa6bb9ebb4b26a23fda790922e1bf2bdd8de522085e9  il2_sidecar_rs/live-fixtures/s3_mock.py  # staged-copy edit (synthetic-mock header label); live hash 3202a774951e8050569932a1776ad363da594c831dda3978934fdbc861521836
b192a98c55ede32448b9b2b20e2a56ef161199819dc652fe6e3cd1d0f49ca955  il2_sidecar_rs/rust-toolchain.toml  # matches sealed 320 manifest
e0b81454a2594138dfb2b2fbedee54e6e652ad454b177741e20dc8799ed5c574  il2_sidecar_rs/src/checkpoint.rs  # matches sealed 320 manifest
0443f6353761d305784d03c47162f98d0556f0c107756039d194e5b6e70b0745  il2_sidecar_rs/src/config.rs  # matches sealed 320 manifest
963e264bcc58586055f034392ea295dce19628fdd92769f41d8a76d33d6cffc4  il2_sidecar_rs/src/crypto.rs  # matches sealed 320 manifest
161a0fab8d2a2f3b6a24058a7e1d3f7c4b04d50cbe52473f0f3c6b9a815c056a  il2_sidecar_rs/src/genesis.rs  # matches sealed 320 manifest
6e7facd23099f85903ea7a99033f3764a5c6e03a41a7101a3e63989b9c7cae94  il2_sidecar_rs/src/gossip.rs  # matches sealed 320 manifest
56fc8f1449392a896edadad50bd07e94aeac036124335ef99c823be8555d5013  il2_sidecar_rs/src/governor.rs  # matches sealed 320 manifest
f75579e783e6616fc7ec090072e8e494e0bfbb117354ae5032826ee6080e3bb6  il2_sidecar_rs/src/http.rs  # matches sealed 320 manifest
e52f23d5239b320e09ce5a00ccd54b20bcc65f73b184db13033d4520b6ae8db7  il2_sidecar_rs/src/http_client.rs  # matches sealed 320 manifest
a6108532fb3b68b6bd59e6ccbe8bdbca37f149e204343feb1921c145144cbc69  il2_sidecar_rs/src/keystore.rs  # matches sealed 320 manifest
efa565904884d2802ac2e3525e95d03f18158334cc04258bc26944251c281f4f  il2_sidecar_rs/src/kms.rs  # matches sealed 320 manifest
6fc750aa8df46f21b6c0db1e0d3684df0532806cdcb840ef7ba22d36439517e5  il2_sidecar_rs/src/lib.rs  # staged-copy edit (kernel drop: pub mod kernel removed + doc comment); live hash 7378d2da5ee1f37a9ae39bbd8fffc3be97e34482fc1eaa04d86fb4c41462488f
781ba3fbb9bfe5199c1a7463043692d626b5d3f8b584b31dadec844afe5f923e  il2_sidecar_rs/src/main.rs  # matches sealed 320 manifest
2d49d5362dc353eb142b3c4e7ee5e381b674a1edbec5b188104ef69079706bfa  il2_sidecar_rs/src/merkle.rs  # matches sealed 320 manifest
a6744134eb1a8e579e6056fc3024c668e7cd6b66e556f1f8e6fbec19441e228d  il2_sidecar_rs/src/operator_failure.rs  # matches sealed 320 manifest
f8e4be809ed26bb34b61720900f08538c3e5b09825d53d9f7bc5bc940c53607a  il2_sidecar_rs/src/otel.rs  # matches sealed 320 manifest
89dc84124e465d6957e1cb587599b0616264990c11201d40c13eb36896b64733  il2_sidecar_rs/src/outbox.rs  # matches sealed 320 manifest
e951f7339cc8ee8402cd3d5ffa002d226942ab5141dfdfa4c6f831cfa998ed84  il2_sidecar_rs/src/overrides.rs  # matches sealed 320 manifest
2cdb895ca65c596fefb1d88f050638fc9b76755d02272211f457fdf0ce192bc7  il2_sidecar_rs/src/pack.rs  # matches sealed 320 manifest
58dadcc41aa8a134c20fd14ea708981103b70b90ccd1761696917e49bec734db  il2_sidecar_rs/src/pkcs11.rs  # matches sealed 320 manifest
2034981c6b1a54812b87910e3138a1d0108c5043d99da07bde5b5246aef84065  il2_sidecar_rs/src/rate_limit.rs  # matches sealed 320 manifest
6c21b2c9aed70ba58b9b5358ac62dc32263150d6236c050759f06c1972f2f67d  il2_sidecar_rs/src/s3.rs  # matches sealed 320 manifest
77e2391d92bceae6d5435102bf562f4db814d7d27470f5a7274abe21221dd797  il2_sidecar_rs/src/scope.rs  # matches sealed 320 manifest
7631ae4790489e0e6b35f95ad61d1dac31ba9b949219b8798315d3a221c19814  il2_sidecar_rs/src/store.rs  # matches sealed 320 manifest
8e6c341d88503ae1b07f5cacb2b238584669b2aaa4c6f618010e2b63b970862f  il2_sidecar_rs/src/tsa.rs  # matches sealed 320 manifest
b2c253d2f1614c719f7a6b4ce62ae14ca1ba1a5e2fd514aef34f33b27ce0c5e6  il2_sidecar_rs/src/vault.rs  # matches sealed 320 manifest
6f8d37a3d75d644730eaa92c2fae1e2a4e140715ad68cafd859f49fc63473c6f  il2_sidecar_rs/src/witness.rs  # matches sealed 320 manifest
0803323935e023eae7de2bfd22d4ec688affe9ab5f3435faad9aa97019185708  il2_sidecar_rs/tests/oracle_parity_test.rs  # matches sealed 320 manifest
93a5a8f04044a6ba61462cd64cb42ca3bac09723aa5eaf91dc8211ce554678bc  il2_sidecar_spec.md  # matches sealed 320 manifest
18dcada730b2ad3cb8965e633a730b24ecb191927963997a413a800f18b5809f  il2_staging_d2/evidence/s3_d3_export_merged.json  # new addition, no 320-manifest entry
abd91d7bd63a21c3ed03a6dad201ffabe9a350e3473772a3d2722981961cd198  il2_staging_d4/evidence/d4_staging_export_merged.json  # new addition, no 320-manifest entry
fe1978650c9bc0f7a7a23d83a151e1abd4cad72a8e392ad35873830274ffe36e  il2_system/keys.py  # matches sealed 320 manifest
6f121cc317d5df355d7d15afe906977f2b89ff32ca6af686f47f4d5002ff605f  il2_system/pure25519.py  # matches sealed 320 manifest
43649be84ea5e0ce3c6ec9c76a2162a140e3464742d721f52e3bb1f6bfa1c3f1  il2_verify_ui/build.js  # matches sealed 320 manifest
d6bfdc43783047fd21469184e43e605eb4a232493d99e25bc2c1e0debfdac0e7  il2_verify_ui/build_fixtures.js  # matches sealed 320 manifest
bc385ff3fd86bddf6567c352763b76b952d7dbfaaf975bc63e934ffda14f52e4  il2_verify_ui/build_pin_fixtures.py  # matches sealed 320 manifest
fc881f33442a1279f2005beedf3162de58cb0f8c3b4b4a3859bde8564af68052  il2_verify_ui/golden_vector_d4_cp0.json  # matches sealed 320 manifest
969f2bcba88966d4f8a202cd811e2d490936b621af0357c5cfa64e52dc61b79a  il2_verify_ui/golden_vectors/README.md  # matches sealed 320 manifest
db9e49703e33d7d3512b4c36756af3b815db67afa5be68e43a38ab912c5475b5  il2_verify_ui/golden_vectors/golden_vectors.json  # matches sealed 320 manifest
ce5b6b73ab99a56a1de86eacc75af1e09ae69fc4a5f8fceebc3ee060704c11a8  il2_verify_ui/il2_verify_ui_spec.md  # matches sealed 320 manifest
903858907a6b8f7d8e3cd921a8cee38bcae0b3fbe24ef8af0a908818ac7dca52  il2_verify_ui/package-lock.json  # matches sealed 320 manifest
be8698e5edfb7018238d94581ff4de60775e34fde6c1720441897c53233e0036  il2_verify_ui/package.json  # matches sealed 320 manifest
38baf73389af36bcda4cd085e208a322d5ee35ec77c2e971ac2289c2e535829c  il2_verify_ui/src/template.html  # synced from live tree (offline badge + IL² Evaluation License badge, v0.1.2); differs from sealed 320 manifest by design; license header added (v0.1.3); badge v1.1 (v0.1.4); self-check stamp (v0.1.5); certificate wording (v0.1.6)
350fb09ef1c62995828006eb8b7423da5a6d771fdfd7eb7c1288ff862ee00457  il2_verify_ui/src/verify_core.js  # matches sealed 320 manifest
9d16b883662ed2756efd7c9e34e6b007c847f3d80ad8ec577c4ce7fec3fedb2d  il2_verify_ui/test_browser.js  # matches sealed 320 manifest
93746a5c50d243173b91712214bd5fd11b0c970983a8ba77241b9da302426143  il2_verify_ui/test_bundles/audit_bundle_d2.zip  # matches sealed 320 manifest
bedceea393196c7c8be41383bc0c6a186d23077957b30409f25f408f7fa36cf9  il2_verify_ui/test_bundles/audit_bundle_d3_rekor_only.zip  # matches sealed 320 manifest
b57519d6f75c4d5e780078f91c9f98e6feade3bb00ac4bbcbc6f052c7f384c4c  il2_verify_ui/test_bundles/audit_bundle_d4.zip  # matches sealed 320 manifest
216d94961e58c01dad814eaf13e4683c916af2d2b6084c1c7b46f316b8705c96  il2_verify_ui/test_bundles/audit_bundle_otel.zip  # matches sealed 320 manifest
51ae06192a1245b8e026f81f0d0a340036580e07b2ba1c5119f00e4f6ca80aa5  il2_verify_ui/test_bundles/audit_bundle_s3d3.zip  # matches sealed 320 manifest
a1dd37c0207c075935ec95904fe6444ee414f2c5f90d951b13ced0dd92b91e9b  il2_verify_ui/test_bundles/d4_broken_prev_hash.json  # matches sealed 320 manifest
28f527fc14b2591a010d46d8fd3d569d47ebca183b383f169e67a183da0baa95  il2_verify_ui/test_bundles/d4_failures_dropped.json  # matches sealed 320 manifest
41bcfde31c1a544d9b54cf5f3ef64510d26809fab8f2e97a79b327f35853c83f  il2_verify_ui/test_bundles/d4_float_flip.json  # matches sealed 320 manifest
aa0fab28f7543992ef7f107ec955098aa4aed90e2b2d58b42ee9cf001c9d71a5  il2_verify_ui/test_bundles/d4_keybreak_synthetic.json  # matches sealed 320 manifest
b6aeaf6f484e98d036d6bac7d3d0b99e36d66f80918c0bb3badc44e227032f3d  il2_verify_ui/test_bundles/d4_missing_rekor_entry.json  # matches sealed 320 manifest
a7f43f721549883ccb824a882c38f21f4443f476931216c4b1d95c478fa506f8  il2_verify_ui/test_bundles/d4_tampered_leaf.json  # matches sealed 320 manifest
c60bee3128954dbd7f6bc920877cd397b8e6fe0cbd2f625a8d35224c3b1d7576  il2_verify_ui/test_bundles/d4_tsa_token_tamper.json  # matches sealed 320 manifest
c9c9df6a59ffc0ad04c116027cfd56b255995890d0ed1a9afa048f475872ca26  il2_verify_ui/test_bundles/failures_clean.json  # matches sealed 320 manifest
e62d1d8f93073d09abdb191bd5c038da0533929dac21889cce64b86a7705fd40  il2_verify_ui/test_bundles/failures_malformed.json  # matches sealed 320 manifest
ca3439eeac95ac6bebbfe91b92e2810353dfac29d65dd213a019871ee302c2f7  il2_verify_ui/test_bundles/pinned_bundle.json  # matches sealed 320 manifest
1c2550f7cfee87b7a94751d6a2e11ea6cafc480d9156764d1be510e711381013  il2_verify_ui/test_bundles/pinned_failures_clean.json  # matches sealed 320 manifest
866bb49b8e5c4af1b6c6edc1451446d039457d69b4369bfee0b8ce6a0c538701  il2_verify_ui/test_bundles/pinned_failures_tampered.json  # matches sealed 320 manifest
991aa58ea75e7ab6157332f4122debb7c9ec34e7386591c6bb5990594b0f2457  il2_verify_ui/test_core.js  # matches sealed 320 manifest
c3fbfac16faeb5e7b487ce531490a3b7157cd5805d94db3b57d7e2cd9ead94ef  il2_verify_ui/test_golden.js  # matches sealed 320 manifest
9a561cb290fe8fd6eb2b74e95c7326e9d42e99db445e875ab7380797e5c2bd99  il2_verify_ui/test_incidents.js  # matches sealed 320 manifest
2cec16c5f601f91da5b3ab8fbc0371df29c21832860ea3a00b269a08d6487572  il2_verify_ui/test_transitions.js  # matches sealed 320 manifest
3d17ba2a0cae1dc92a85a951e90a61761bdf36fa63e7a7a87b7df335cd459d04  il2_verify_ui/test_transitions_parity.py  # matches sealed 320 manifest
7dd0fd287fd27cedd55d753ed404bfbcc89a9284d91c166c0fb89aa5275ed669  operator_failure/README.md  # matches sealed 320 manifest
dfc6882b52d1fc020e60d3585861e5ed9c4c077c0085332b01df8fed45221048  operator_failure/check_catalog_n22_n30.py  # matches sealed 320 manifest
65f733da7e1832e616158c80ac48c8ad133e1da7450bbb97a16fa84dd9cd1b92  operator_failure/generate_vectors.py  # matches sealed 320 manifest
26750b55b95d13b82468a5c0ead62ff56bb5c4a4dfab2773a448a6c8c09525f1  operator_failure/golden_vectors.json  # matches sealed 320 manifest
ad5765088d8a759449447d862a623d6a589d271aa51414a2b35bf1fd4d741d4e  operator_failure/run_vectors.sh  # matches sealed 320 manifest
8c65996a2a7f777220afd07a21c4c7b9d56607a07c91bd5130b51c3811a30b13  operator_failure_spec.md  # matches sealed 320 manifest
bcc20bb64060811f53c87b81107d540126a30253e38c03d37aae0e10db828349  otel_adapter/digest_check.py  # matches sealed 320 manifest
9ba7ad58cc735d4051a57c76529e6aabc9cf4109bc0a06d0511bcbcf77e419f6  otel_adapter/generate_otel_parity_fixtures.py  # matches sealed 320 manifest
856468d45c904a071412376e0d1e8815dc846c758083188e151bc9484f40f3ab  otel_adapter/oracle_expected.txt  # matches sealed 320 manifest
e6c2219107230c2d4860cecb02704b7cfbd1b8e684c8f7ab14c4cadf211b3311  otel_adapter/oracle_sample_span.json  # matches sealed 320 manifest
55854deb44d48ad3f3347fc9819723cd3d1c5c1c6f4d19b814488fd82924f13a  otel_adapter/oracle_smoke_test.py  # matches sealed 320 manifest
77d879f83393d8827ca1865441e9e0cf8abccb95cea22917987c2469d08b603f  otel_adapter/otel_ingress_spec.md  # matches sealed 320 manifest
03ef661a28bb98920a41a7bb789a2986df1e2e3544a20aeb18877cf7f828c680  otel_adapter/otel_parity_fixtures/01_traces_valid.json  # matches sealed 320 manifest
2bec658d84ce733e289115b65e7c43861af8b2e26fa405ae5313aecc7d781147  otel_adapter/otel_parity_fixtures/02_logs_genai_and_non_genai.json  # matches sealed 320 manifest
392411674dfeb4a61eb3b52bd168dcb9c31008b64804f8bca13ad7843de1018e  otel_adapter/otel_parity_fixtures/03_metrics_deferred_400.json  # matches sealed 320 manifest
5f02abf93324a5f31ba9b3422f5674a9d4127b40267445fc0212742c8057a56f  otel_adapter/otel_parity_fixtures/04_bad_schema_400.json  # matches sealed 320 manifest
ae0359f9c42496bb16c13db357803aaa923d9bb767a75e8c9fe0605a6156067b  otel_adapter/otel_parity_fixtures/05_malformed_json.txt  # matches sealed 320 manifest
c7a241167a4e437f6a9f3e63879bfc609c5370cdd29bd897b791ca474b3b688e  otel_adapter/otel_parity_fixtures/oracle_expected.json  # matches sealed 320 manifest
0803323935e023eae7de2bfd22d4ec688affe9ab5f3435faad9aa97019185708  otel_adapter/tests/oracle_parity_test.rs  # matches sealed 320 manifest
c0fc8a6fa1d4d7b8fec86e453043963f0125587e1a26d5ed180e2d222576f860  otel_adapter/tests/oracle_parity_test_jsonl_v1.rs  # matches sealed 320 manifest
5036b84462dfb487e48a68ef8dad31524c1fe8e2097c85ac4e309241d372bdd2  otel_adapter/verify_otel_parity.py  # matches sealed 320 manifest
38465ac186e0eba447a00d4a16c68d42795259d9170a31ff14fd381f9a833580  packs/eu_ai_act_v1.json  # matches sealed 320 manifest
a8fcf0dc5f55174481563a8dfb79cce408f7911cba46561a3185b778455f4876  packs/il2_scope_gate_v1.json  # matches sealed 320 manifest
c22de9bf9afda215571e8565c5314664d6713463878986b1dfd2b62aad612c1c  packs/iso_iec_42001_v1.json  # matches sealed 320 manifest
9a58d32638c59f60b1696dbb4c9180001f9c24afe6638dd641cb4194d9de47d8  packs/nist_ai_rmf_v1.json  # matches sealed 320 manifest
5eb65cc7ea66b37882d17c709b04046fff8ac58f489d2e719dc5defdbeaf3af5  rm9_d4_proof_fixture.json  # matches sealed 320 manifest
733d1dff1fb2f419e0335d93c4d5fea8dea62430203fd932630be92dff092894  test_il2_anchoring.py  # matches sealed 320 manifest
838ce4d0366b36e60c0a0df63eb475d94597910fc42fce6d246974ec3b126c28  test_il2_anchoring_fleet.py  # matches sealed 320 manifest
1745c7a5a26119f42e5288b1f440c3e127fb527bffca8b0a7a3c62388639d615  test_il2_anti_entropy.py  # matches sealed 320 manifest
ce99588ca248edafeb0220c9ff35d9b2155a482ffd8357257c3a2af1def29652  test_il2_attestation_anchoring.py  # matches sealed 320 manifest
dfd1ec57c4656688333c8d490f2c3b6c4d573f7ecab8f506990ce155513ee3c1  test_il2_attestation_cross_track.py  # matches sealed 320 manifest
1723dc72ab4b353cad93deb6579ae7da76ede6feb0936a56799acb883ab7dd09  test_il2_attestations.py  # matches sealed 320 manifest
23f67683401bc82b541def745228906b7ca8a2535f03fa90e4de0c829a404b30  test_il2_auditor.py  # matches sealed 320 manifest
c1a25ea3f5b59d404d03ce9bb2834d47f7a72744b159b93e942d131f93aa5bcf  test_il2_auditor_overrides.py  # matches sealed 320 manifest
fc36cad813787a9b696cfea6620f032ae242ba49067dd517df5dc3ea983346fc  test_il2_certification_page.py  # matches sealed 320 manifest
97ad70984a7d721219a68445706c35dcff081763988142420b8f5ea3ce67dd1a  test_il2_checkpoint_cross_track.py  # matches sealed 320 manifest
8bd73091b1e9ab7973ad221ce4c9e6c0cf35f62002098e95c1cd2126895debf0  test_il2_containment.py  # staged-copy edit (section 14 skip-guard); live hash b9af733ca56c299f3818dc0a9e8d0b7c48726b0cd0485484ba959576e66db811
3a8b7d7df5ba47682bf02950dd50e486715bf2d85024c82aff76f110f542d324  test_il2_crypto_agility.py  # matches sealed 320 manifest
5ec2afae1be48ef55d3c187e2b703a15e7b0a5ad3901145c23766b3db3e68676  test_il2_dynamic_membership.py  # matches sealed 320 manifest
7c8b924a8b7605c08816d0181799351797995627a35f4a73d77ae4a5d7b8ac86  test_il2_evidence.py  # matches sealed 320 manifest
c5538b7ca6b45f4f7888a77d0250a8d7aff910dfd3c4ea532c54234c78c69e1c  test_il2_export.py  # matches sealed 320 manifest
05f4cf87bcb51aebf2db4a8e0151993a92451ae0559de0092daa40a17918de5f  test_il2_filtered_export.py  # matches sealed 320 manifest
9679d18a0f99adc09bf2831d238405dbdceb9e8c78c3db0925e68d7b3223aeb7  test_il2_fleet.py  # matches sealed 320 manifest
473ca0e45a38b04133ff3e10daa79cf8ea7681082c26784a17d582114df09cb0  test_il2_gateway_auth.py  # matches sealed 320 manifest
ae892b4dfa30b107286624ec62444acb5478527262539e88b6302e328500af88  test_il2_governance_witness.py  # matches sealed 320 manifest
da09131eb11df2ae4cc40acfac1694d8934d760d7f7bdbef69ab8b0da370679d  test_il2_iso42001.py  # matches sealed 320 manifest
e66677910b307d9eb62c08199e553317d157e9932f3ae4c38737b616ec249bac  test_il2_jurisdiction.py  # matches sealed 320 manifest
0f286911e3ac7f535b0bde5381abf6b92a16c3ee69a74aaa06a41f52cf066991  test_il2_live_cold.py  # matches sealed 320 manifest
5e9ce5b9fdc7b83aef6215c305cff062fd6eadb4de8a4bc86ea7616d0786b8d1  test_il2_membership.py  # matches sealed 320 manifest
e5ae250ae56d30392b9fb743d7229850949ef406e75d4073cc7db4f28c3b0b3c  test_il2_multi_tsa.py  # matches sealed 320 manifest
bb03c61eb3b37997b7831fa8dc53d881a0ae4c178f5d3bdd5ddf5308ea729182  test_il2_multi_witness.py  # matches sealed 320 manifest
4adee8addd3f11f8e74907b1622139448cfbfa2af8f1759fcdbcedf6d469f14d  test_il2_nist_ai_rmf.py  # matches sealed 320 manifest
b6253ab515ead93567ee6d14cfd552d07602e1cb535b99cad4ec11e10765232a  test_il2_operator_failure.py  # matches sealed 320 manifest
034f614f6fc6edcc67cd1599b415cc8e6b56f57c45df6989af548b4eaa64903d  test_il2_overrides.py  # matches sealed 320 manifest
57587e1c4a09017bb252892f2382d80ba7ea47b5002cee44fda02aa4f1d9eb2f  test_il2_pack_pipeline.py  # staged-copy edit (_rules() fixture inlined); live hash 427ca751c20bbf8c560f29cb3cc728042a6d97273a5b85e6f53a80963d6dd8f4
25f8d6de365f31e9712e5555b92586a2a4cf1b704be65a1dd5a188eba71564be  test_il2_packaging.py  # staged-copy edit (packaging skip); live hash 276bb9a4ddf5fada6ee0794722b7bd975d36d9df0a6bbdfe5886f437558b770d
6b9bdd6fd1eeb78a35da2500b507d3b21ade35f4fea74cf3df4e697caf610df0  test_il2_rate_limiting.py  # matches sealed 320 manifest
19c0f9e83ed447a928a95bac3dbba6fc9f24b00354bf09fcc8f76e3e8e642b99  test_il2_replay.py  # matches sealed 320 manifest
d2b9a946a0afb73995d146e2afc0cf82c89525e721fb2b488fb126e0353c8355  test_il2_rfc3161.py  # matches sealed 320 manifest
d8d40d7d2be3529baf9024b8b1e267676fa28497c5a60f04263e43a1b2a753f3  test_il2_scope_auditor.py  # matches sealed 320 manifest
7e1fc448c7af3c9de6d5dfdafc5fee238723ff0ce3ec57796ed8e78fa8b2984c  test_il2_scope_pack.py  # matches sealed 320 manifest
e1dce92663076127a7207028219f3339aeaaeaf2b0362258be75206c52d0ab20  test_il2_signed_operator_authorization.py  # matches sealed 320 manifest
e9592b27fba62ab62f1afe6c1304f26dce1adad91a46e8b157cdb540d9c8827f  test_il2_signed_reports.py  # matches sealed 320 manifest
11546d7257799239a95d7e0d9f519bd6a895d1ba0b9eb01df90f5c63855abe8e  test_il2_standalone_verifier.py  # matches sealed 320 manifest
7655d21ceb881061572f9810f91b5db1fe18c91c05067f853c8e03de2179533a  test_il2_stress_fuzz.py  # matches sealed 320 manifest
3de8a992b2a1d6b81fa75ef939b39c30e7c08d1aca8a983012c58dddb937b8fd  test_il2_stress_inversion.py  # matches sealed 320 manifest
d51d926173b6154fecf75235aeb6934efd951bbb7b8624409f3cde688058d044  test_il2_super_checkpoints.py  # matches sealed 320 manifest
41893b5cf743d9e18f42da20f91ee1eb3829885cf36242f0ebc41468de2f531a  test_il2_tenant.py  # matches sealed 320 manifest
38af85a990da53a0e7cee01ee0f5dc4f1e59ab4515d2d8fcffba896fb92cbb5f  test_il2_trust_bundle.py  # matches sealed 320 manifest
8bf5aac0206f24b39f83cc54025322c5587fba1d2a4253bd5efe263f13496a1a  test_il2_witness.py  # matches sealed 320 manifest
b67827768b3b049251882d29254d4625372b398c4a9347c1fdf556851a44d5f7  test_il2_witness_production.py  # matches sealed 320 manifest
49233afd5ebf31958d11a99683aace8ce2bee6643b8e555e38f951ae07e27dbd  tools/check_operator_failure_parity.py  # matches sealed 320 manifest
e6a5183391e9362b4a7f3ddd62c769d56e3594f4e1e592e410ab922a743d6d62  tools/il2_doctor.py  # matches sealed 320 manifest
32c29c31ec4897edbbdac3890381d26274a8960ada5213881f03dbe44715eac1  tools/make_certification_page.py  # matches sealed 320 manifest
00cc67794b195315fccfd19a1d79abd2ad255c2a94d3d2f993c2ccab43b7e155  tools/release_gate.sh  # matches sealed 320 manifest
eac15389c8c3c2a1ce7efb57377d03db92c28132db834e1a747a761cd9682c74  tools/test_il2_keygen.sh  # matches sealed 320 manifest
