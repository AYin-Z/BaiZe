#include <Python.h>
static PyModuleDef setup_mod = { PyModuleDef_HEAD_INIT, "extension", NULL, -1, NULL };
PyMODINIT_FUNC PyInit_extension(void) { return PyModule_Create(&setup_mod); }
