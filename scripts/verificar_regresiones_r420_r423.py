#!/usr/bin/env python3
"""Native documentary integration tests; fixtures never become study data."""
import os
import sys
import unittest

SUITES=(('test_documentary_readiness.py',12),('test_documentary_reconciliation.py',12),('test_documentary_cycle.py',12),('test_documentary_successor.py',7))


def main():
    os.environ['ARDREC_TEST_NATIVE']='1';sys.dont_write_bytecode=True
    total=0
    for pattern, expected in SUITES:
        loader=unittest.TestLoader(); suite=loader.discover('lab/tests',pattern=pattern)
        if loader.errors or suite.countTestCases()!=expected:
            raise SystemExit('DISCOVERY_DRIFT:'+pattern+':'+str(suite.countTestCases()))
        result=unittest.TextTestRunner(verbosity=1).run(suite)
        if not result.wasSuccessful() or result.skipped or result.expectedFailures or result.unexpectedSuccesses or result.testsRun!=expected:
            raise SystemExit('TEST_FAILURE:'+pattern)
        total+=result.testsRun
        print('PASS '+pattern+' '+str(expected)+'/'+str(expected),flush=True)
    print('R420_R423_NATIVE_REGRESSIONS='+str(total)+'/43')
    print('EXPERIMENTAL_ADMISSION=NOT_GRANTED; P8=NO-GO')

if __name__=='__main__':main()
