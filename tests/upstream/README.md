test-aes.py and test-blockfeeder.py are the two test scripts from the pyaes 1.6.1 sdist, under its MIT license (header kept in each file).
The word pyaes is replaced by pyaesng everywhere except in the link to pyaes issue 15. test-blockfeeder.py also gives each CTR object an explicit Counter(), because pyaesng has no default counter.
tests/test_upstream.py runs both scripts.
