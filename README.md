# Project Zro-Attest PoC

This is the first implementation slice of the Zro verifiable zero-retention prototype.

```text
[model files] -> [model manifest] -> [trusted digest]
                                      |
[mock response] -> [runtime/audit metadata] -> [fail-closed verifier]
```

The current code verifies protocol consistency only. It does not claim that the audit collector is honest or that the host cannot tamper with runtime state.

Run: `python -m unittest discover -s tests -v`

The next integration step is a real HTTP service, followed by a version-pinned zkVM verifier.