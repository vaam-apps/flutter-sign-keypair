# Risks and technical debt

| Risk                                          | Impact                                     | What holds it today                                                         | Source                                                     |
| --------------------------------------------- | ------------------------------------------ | --------------------------------------------------------------------------- | ---------------------------------------------------------- |
| No key attestation                            | The backend cannot check where a key lives | The plugin reports the backing; the backend treats it as the device's claim | [Not supported](../guide/platforms.md#not-supported)       |
| No native implementation on Windows and Linux | Keys there are software keys               | The fallback reports `software`, loudly                                     | [Platform support](../guide/platforms.md#platform-support) |
