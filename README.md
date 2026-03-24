# idaExportSymbol

* Update: `20260324`

## Function

IDA Plugin, to export all symbols (Functions + Names) from IDA to a JSON file. Designed for Mach-O binaries (iOS / macOS).

Features:

* Export **Functions** symbols (with address, name, size)
* Export **Names** symbols (with address, name), deduplicated against Functions
* Support **demangled names** (C++, Swift, ObjC)
* Output merged symbol list to a single JSON file
* Auto-detect output folder from IDA input file path or IDB location

## Git Repo

https://github.com/crifan/idaExportSymbol

https://github.com/crifan/idaExportSymbol.git

## Usage

### 1. Config (Optional)

Edit the config section at the top of `idaExportSymbol.py` if needed:

```python
isVerbose = False          # set True for detailed logging
isExportToFile = True      # set False to only print summary without file export
enableDemangleName = True  # set False to keep mangled names
```

### 2. Run

`IDA Pro` -> `File` -> `Script file ...` -> (Double click to) Run this script: `idaExportSymbol.py`

### 3. Output

Exported JSON file in the same directory as the input binary, eg:

```
WhatsApp_IDASymbols_FunctionsNames_20260311_153000.json
```

### Output Format

JSON array of symbol objects:

```json
[
  {
    "name": "-[AppDelegate application:didFinishLaunchingWithOptions:]",
    "address": "0x100005C00",
    "size": "0x1A8"
  },
  {
    "name": "_OBJC_CLASS_$_AppDelegate",
    "address": "0x1020B4E00"
  }
]
```

* Functions symbols include `name`, `address`, `size`
* Names symbols include `name`, `address` (no `size`)

### Summary Output Example

```
Total IDA symbols count: 285306
  Functions symbol count: 202152
    Total Functions count: 205320
    Invalid Functions symbol count: 3168
  Names symbol count: 83154
    Total Names count: 300516
    Duplicated Names count: 215624
    Invalid Names count: 1738
```

## Related

* [restore-symbol](https://github.com/crifan/restore-symbol) - Restore stripped Mach-O symbol table using exported IDA symbols

## History

* Old
  * https://github.com/crifan/restore-symbol/blob/master/tools/IDAScripts/export_ida_symbol/exportIDASymbol.py
