# Files for the trial

The trial's server sees this folder as `/trial`, and cannot write to it. Put a file here that one of
your settings in `../trial.env` names, for example the certificate of your own authority:

```text
PROBECTL_SIEM_CA_FILE=/trial/my-authority.pem
```

Then run `./scripts/trial.sh` again. Git ignores everything in this folder but this page.
