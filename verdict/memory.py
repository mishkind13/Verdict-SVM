"""Ограничение рабочего набора собственного процесса для отображений крупных файлов."""

import ctypes as ct
from ctypes import wintypes

# Оставить часть общего бюджета загрузчику и вложенным процессам распаковки.
TOTAL_LIMIT = 512_000_000
WORKING_SET = 192 * 1024**2
# Пять одновременно открытых декодеров. Остаток оставлен загрузчику и служебным страницам.
DECODER_SETS = tuple(size * 1024**2 for size in (88, 56, 40, 32, 28))
HARD_MIN = 1
HARD_MAX = 4


def quota(api, handle=-1, maximum=WORKING_SET):
    """Сохранить существующий минимум и никогда не ослаблять действующий жёсткий максимум."""
    low, high, flags = ct.c_size_t(), ct.c_size_t(), wintypes.DWORD()
    current = wintypes.HANDLE(handle)
    if not api.GetProcessWorkingSetSizeEx(current, ct.byref(low), ct.byref(high), ct.byref(flags)):
        return False
    if flags.value & HARD_MAX and high.value <= maximum:
        return True
    if low.value > maximum:
        return False
    return bool(
        api.SetProcessWorkingSetSizeEx(
            current, low.value, maximum, HARD_MAX | (flags.value & HARD_MIN)
        )
    )


def bound_memory(handle=-1, maximum=WORKING_SET):
    """Ограничить сканер или его новый декодер и прочитать фактический предел Windows."""
    api = ct.WinDLL("kernel32", use_last_error=True)
    get = api.GetProcessWorkingSetSizeEx
    get.restype = wintypes.BOOL
    size = ct.POINTER(ct.c_size_t)
    get.argtypes = [wintypes.HANDLE, size, size, ct.POINTER(wintypes.DWORD)]
    set_limit = api.SetProcessWorkingSetSizeEx
    set_limit.restype = wintypes.BOOL
    set_limit.argtypes = [wintypes.HANDLE, ct.c_size_t, ct.c_size_t, wintypes.DWORD]
    if not quota(api, handle, maximum):
        return False
    low, high, flags = ct.c_size_t(), ct.c_size_t(), wintypes.DWORD()
    if not get(wintypes.HANDLE(handle), ct.byref(low), ct.byref(high), ct.byref(flags)):
        return False
    return bool(flags.value & HARD_MAX and 0 < high.value <= maximum)
