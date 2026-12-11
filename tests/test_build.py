"""Discover the independently authored synthetic builder regression cases."""
import importlib.util,pathlib,unittest
HERE=pathlib.Path(__file__).resolve().parent
SCRIPTS=HERE.parent/'scripts'
spec=importlib.util.spec_from_file_location('suite',SCRIPTS/'test_builder_suite.py')
suite=importlib.util.module_from_spec(spec);spec.loader.exec_module(suite)
spec=importlib.util.spec_from_file_location('builder',SCRIPTS/'build_repo.py')
builder=importlib.util.module_from_spec(spec);spec.loader.exec_module(builder)
suite.B=builder

def load_tests(loader, tests, pattern):
    result=unittest.TestSuite()
    for name in ['ArchiveTests','ArchiveRejectionTests','ControlTests','OrderingTests','PublicationTests','PathSafetyTests']:
        result.addTests(loader.loadTestsFromTestCase(getattr(suite,name)))
    return result
