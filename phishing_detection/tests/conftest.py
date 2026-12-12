import os

# Never touch the network for the Public Suffix List in tests.
os.environ.setdefault("PHISHDET_PSL_UPDATE", "0")
