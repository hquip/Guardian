import builtins
import dis
import gc
import json
import os
import sys
import types


def inspect_runtime():
    hits = []
    limited = False
    steps = 0
    checked = set()

    def visit():
        nonlocal steps, limited
        steps += 1
        if steps > 100000:
            limited = True
            return False
        return True

    def add(label):
        nonlocal limited
        if len(hits) >= 64:
            limited = True
        elif label not in hits:
            hits.append(label[:300])

    def origin(file, check_disk=True):
        nonlocal limited
        if not isinstance(file, str):
            return ''
        if file in ('<string>', '<exec>') or file.endswith(' (deleted)'):
            return '动态或已删除来源'
        if os.path.isabs(file) and os.path.normpath(file).startswith(('/tmp/', '/var/tmp/', '/dev/shm/')):
            return '临时目录来源'
        if check_disk and not file.startswith('<'):
            try:
                os.stat(file)
            except FileNotFoundError:
                return '磁盘缺失来源'
            except OSError:
                limited = True
        return ''

    for name, module in list(sys.modules.items()):
        if not visit():
            break
        if not isinstance(module, types.ModuleType):
            continue
        meta = vars(module)
        spec = meta.get('__spec__')
        loader = getattr(spec, 'loader', None)
        spec_origin = getattr(spec, 'origin', None)
        if spec_origin in ('built-in', 'frozen') or name.split('.')[0] in sys.builtin_module_names:
            continue
        # Zip imports have an archive, not an individual filesystem entry.
        if type(loader).__module__ == 'zipimport':
            continue
        path = meta.get('__file__')
        if path:
            reason = origin(path)
        elif name == '__main__' or getattr(spec, 'submodule_search_locations', None) is not None:
            continue
        elif name.split('.')[0] in getattr(sys, 'stdlib_module_names', ()):
            continue
        else:
            reason = '无文件来源'
        if reason:
            add('已加载模块 ' + str(name) + ': ' + reason)

    for hook in list(sys.meta_path) + list(sys.path_hooks):
        if not visit():
            break
        candidate = hook if isinstance(hook, (type, types.FunctionType)) else type(hook)
        module = getattr(candidate, '__module__', '')
        if module in ('_frozen_importlib', '_frozen_importlib_external', 'zipimport', '_distutils_hack'):
            continue
        add('自定义导入钩子: ' + str(module) + '.' + str(getattr(candidate, '__name__', '?')))

    for name, module in (('eval', 'builtins'), ('exec', 'builtins'),
                         ('__import__', 'builtins'), ('open', 'io')):
        fn = vars(builtins).get(name)
        if not isinstance(fn, types.BuiltinFunctionType) or fn.__name__ != name or fn.__module__ not in (module, '_' + module):
            add('builtins.' + name + ' 偏离内置实现')

    def inspect_function(fn, label):
        nonlocal limited
        if isinstance(fn, (types.MethodType, classmethod, staticmethod)):
            fn = fn.__func__
        if not isinstance(fn, types.FunctionType) or id(fn) in checked:
            return
        checked.add(id(fn))
        code = fn.__code__
        reason = origin(code.co_filename)
        if reason:
            add(label + ' ' + fn.__qualname__ + ': ' + reason)
            return
        if not set(code.co_names).intersection(('eval', 'exec', 'subprocess', 'popen')):
            return
        if len(code.co_code) > 65536:
            limited = True
            return
        names = {i.argval for i in dis.get_instructions(code)
                 if i.opname in ('LOAD_GLOBAL', 'LOAD_NAME', 'LOAD_ATTR', 'LOAD_METHOD')}
        if names.intersection(('eval', 'exec', 'subprocess', 'popen')):
            add(label + ' ' + fn.__qualname__ + ': 动态执行调用')

    def traverse(entries, label, depth=0):
        nonlocal limited
        if depth > 8:
            limited = True
        elif isinstance(entries, dict):
            traverse(list(dict.values(entries)), label, depth + 1)
        elif type(entries) in (list, tuple):
            for entry in entries:
                if not visit():
                    return
                if type(entry) in (list, tuple) or isinstance(entry, (dict, types.FunctionType, types.MethodType)):
                    traverse(entry, label, depth + 1)
                else:
                    info = getattr(entry, '__dict__', {})
                    for key in ('endpoint', 'callback', '_callback', 'dispatch', 'cls'):
                        fn = info.get(key)
                        inspect_function(fn, label)
                        if isinstance(fn, type):
                            inspect_function(vars(fn).get('dispatch'), label)
                    if any(base.__module__ == 'starlette.middleware' and base.__name__ == 'Middleware'
                           for base in type(entry).__mro__):
                        for key in ('options', 'kwargs'):
                            kwargs = info.get(key)
                            if isinstance(kwargs, dict):
                                inspect_function(dict.get(kwargs, 'dispatch'), label)
                    for key in ('routes', 'url_patterns', 'urlconf_name'):
                        if type(info.get(key)) in (list, tuple):
                            traverse(info[key], label, depth + 1)
        else:
            inspect_function(entries, label)

    http_server = sys.modules.get('http.server')
    handler = vars(http_server).get('BaseHTTPRequestHandler') if http_server is not None else None
    for obj in gc.get_objects():
        if not visit():
            break
        if handler is not None and isinstance(obj, type) and obj is not handler and issubclass(obj, handler):
            for method, fn in vars(obj).items():
                if method.startswith('do_'):
                    inspect_function(fn, 'HTTP ' + method)
        cls = type(obj)
        module = cls.__module__
        if module.startswith(('flask.', 'fastapi.', 'starlette.', 'django.urls.')) or isinstance(obj, types.ModuleType):
            # Framework apps subclassed by the service retain a known framework base.
            relevant = True
        else:
            relevant = any(base.__module__.startswith(('flask.', 'fastapi.', 'starlette.')) for base in cls.__mro__[1:])
        if not relevant:
            continue
        meta = getattr(obj, '__dict__', {})
        for key in ('view_functions', 'before_request_funcs', 'after_request_funcs', 'routes', 'user_middleware', 'urlpatterns'):
            if key in meta:
                traverse(meta[key], key)
    return {'hits': hits, 'limited': limited}


with os.fdopen(os.open(_guardian_path, os.O_WRONLY | os.O_NOFOLLOW), 'w', encoding='utf-8') as result:
    json.dump(inspect_runtime(), result)
