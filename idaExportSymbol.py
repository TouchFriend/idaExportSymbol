# Function: IDA script plugin, export (Functions, Names) symbol from IDA (for Mach-O format)
# Author: Crifan Li
# Update: 20261211 (optimized: filter dangerous Swift symbols to prevent LLDB crash)
# Repo: https://github.com/crifan/idaExportSymbol
#
# 优化内容：
# 1. 导出时自动过滤所有会导致 LLDB demangleSymbolicReference 崩溃的符号
# 2. 过滤规则：_TtC/_TtP、纯 $s mangled、__imp__$s、swift_ 相关、j_ thunk 等
# 3. 增加过滤统计输出

import idautils
import idc
import idaapi
import ida_loader
import ida_nalt
import ida_segment
import operator
import csv
import sys
import json
import re
import os
from datetime import datetime, timedelta
from datetime import time as datetimeTime
import time
import codecs

################################################################################
# Config & Settings
################################################################################

isVerbose = False
# isVerbose = True
print("isVerbose=%s" % isVerbose)

isExportToFile = True
# isExportToFile = False
print("isExportToFile=%s" % isExportToFile)

# 是否启用 demangle（建议保持 True，过滤逻辑会处理危险名字）
enableDemangleName = True
# enableDemangleName = False
print("enableDemangleName=%s" % enableDemangleName)

# ========== 核心开关：是否过滤危险的 Swift 相关符号 ==========
# True  = 过滤（推荐，防止 LLDB 崩溃）
# False = 不过滤，保持原行为
filterDangerousSwiftSymbols = True
print("filterDangerousSwiftSymbols=%s" % filterDangerousSwiftSymbols)

if isExportToFile:
    outputFolder = None
    print("outputFolder=%s" % outputFolder)

################################################################################
# Util Function
################################################################################

def logMain(mainStr):
    mainDelimiter = "=" * 40
    print("%s %s %s" % (mainDelimiter, mainStr, mainDelimiter))

def logSub(subStr):
    subDelimiter = "-" * 30
    print("%s %s %s" % (subDelimiter, subStr, subDelimiter))

def datetimeToStr(inputDatetime, format="%Y%m%d_%H%M%S"):
    return inputDatetime.strftime(format=format)

def getCurDatetimeStr(outputFormat="%Y%m%d_%H%M%S"):
    return datetimeToStr(datetime.now(), format=outputFormat)

def saveJsonToFile(fullFilename, jsonValue, indent=2, fileEncoding="utf-8"):
    with codecs.open(fullFilename, 'w', encoding=fileEncoding) as jsonFp:
        json.dump(jsonValue, jsonFp, indent=indent, ensure_ascii=False)

def isObjcFunctionName(funcName):
    isMatchObjcFuncName = re.match(r"^[\-\+]\[\w+ [\w\.\:]+\]\w*$", funcName)
    return bool(isMatchObjcFuncName)

def should_skip_symbol(name):
    """
    判断是否应该跳过该符号（防止 LLDB Swift demangle 崩溃）
    过滤规则：
      1. 纯 Swift mangled（$s / _$s / $S / _$S）
      2. 导入的 Swift 符号（__imp__$s）
      3. IDA 生成的 Swift 类方法（_TtC / _TtP / _TtGC / _TtGO）
      4. 其他明显 Swift 相关名字
      5. j_ 开头的 thunk
    """
    if not name:
        return True

    if not filterDangerousSwiftSymbols:
        return False

    # 1. 纯 Swift mangled
    if name.startswith(("$s", "_$s", "$S", "_$S")):
        return True

    # 2. 导入的 Swift 符号
    if name.startswith("__imp__$s") or name.startswith("__imp__$S"):
        return True

    # 3. IDA 生成的 Swift 类/协议相关
    if any(p in name for p in ("_TtC", "_TtP", "_TtGC", "_TtGO", "_TtS")):
        return True

    # 4. 其他明显 Swift 风格
    if any(x in name for x in (
        "protocol witness for",
        "lazy protocol witness",
        "outlined init",
        "outlined destroy",
        "partial apply",
        "closure #",
        "swift_endAccess",
        "swift_",
        "j__swift",
        "j_j__swift",
    )):
        return True

    # 5. j_ 开头的 thunk（很多是 Swift 相关）
    if name.startswith("j_") or name.startswith("j__"):
        return True

    return False

#-------------------- IDA Utils --------------------

def ida_getInfo():
    return idaapi.get_inf_structure()

def ida_printInfo(info):
    print("version=%s" % info.version)
    print("is64Bit=%s" % info.is_64bit())
    print("procName=%s" % info.procname)
    print("entryPoint=0x%X" % info.start_ea)
    print("baseAddr=0x%X" % info.baseaddr)

def ida_getSegmentList():
    segList = []
    segNum = ida_segment.get_segm_qty()
    for segIdx in range(segNum):
        curSeg = ida_segment.getnseg(segIdx)
        segList.append(curSeg)
    return segList

def ida_getDemangledName(origSymbolName):
    retName = origSymbolName
    demangledName = idc.demangle_name(origSymbolName, idc.get_inf_attr(idc.INF_SHORT_DEMNAMES))
    if demangledName:
        retName = demangledName

    isNotObjcFuncName = not isObjcFunctionName(retName)
    if isNotObjcFuncName:
        retName = retName.replace("?", "")
        retName = retName.replace(" ", "_")
        retName = retName.replace("*", "_")
    return retName

def ida_getCurrentFolder():
    curFolder = None
    inputFileFullPath = ida_nalt.get_input_file_path()

    if inputFileFullPath and os.path.exists(inputFileFullPath):
        if not inputFileFullPath.startswith("/var/containers/Bundle/Application"):
            curFolder = os.path.dirname(inputFileFullPath)

    if not curFolder:
        print("Input file path invalid or not found. Fallback to IDB path.")
        idb_full_path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
        curFolder = os.path.dirname(idb_full_path)

    curFolder = os.path.abspath(curFolder)
    print("Final curFolder=%s" % curFolder)
    return curFolder

################################################################################
# Main
################################################################################

logMain("Prepare")

imageBase = idaapi.get_imagebase()
print("Image Base: 0x%X = %d" % (imageBase, imageBase))

idaVersion = idaapi.IDA_SDK_VERSION
print("IDA Version: %s" % idaVersion)

idaRootFilename = ida_nalt.get_root_filename()
print("IDA root filename: %s" % idaRootFilename)

if isExportToFile:
    if not outputFolder:
        outputFolder = ida_getCurrentFolder()
        print("outputFolder=%s" % outputFolder)

changeLogStr = "FunctionsNames"
outputFilename = "IDASymbols"
outputFullFilename = "%s_%s_%s_%s.json" % (idaRootFilename, outputFilename, changeLogStr, getCurDatetimeStr())
print("outputFullFilename=%s" % outputFullFilename)

# Find last valid segment end address
lastDataSectionCandidates = ["__common", "__bss", "__data", "__objc_data", "__la_symbol_ptr", "__got"]
lastValidEndAddr = None
for secName in lastDataSectionCandidates:
    seg = ida_segment.get_segm_by_name(secName)
    if seg:
        print("Found section '%s': [0x%X-0x%X]" % (secName, seg.start_ea, seg.end_ea))
        if lastValidEndAddr is None or seg.end_ea > lastValidEndAddr:
            lastValidEndAddr = seg.end_ea

if lastValidEndAddr is None:
    segList = ida_getSegmentList()
    if segList:
        lastSeg = segList[-1]
        lastValidEndAddr = lastSeg.end_ea
        print("Fallback to last segment: [0x%X-0x%X]" % (lastSeg.start_ea, lastSeg.end_ea))
    else:
        lastValidEndAddr = 0xFFFFFFFFFFFFFFFF
        print("Warning: no segments found, disabling address filter")

print("End valid Functions Symbol address: 0x%X" % lastValidEndAddr)

functionsSymbolDictList = []

logMain("Exporting IDA Symbols")

logSub("Functions Symbols")

functionAddrList = list(idautils.Functions())
totalFunctionsCount = len(functionAddrList)
print("totalFunctionsCount=%s" % totalFunctionsCount)

validFunctionsSymbolCount = 0
invalidFunctionsSymbolCount = 0
skippedSwiftCount = 0

eliteLogPerNum = max(int(totalFunctionsCount / 100), 1)
print("eliteLogPerNum=%s" % eliteLogPerNum)

curNum = 0
for curFunc in functionAddrList:
    curNum += 1
    curFuncAddrStr = "0x%X" % curFunc
    curFuncName = idc.get_func_name(curFunc)

    if enableDemangleName:
        curFuncName = ida_getDemangledName(curFuncName)

    # ========== 过滤危险 Swift 符号 ==========
    if should_skip_symbol(curFuncName):
        skippedSwiftCount += 1
        if isVerbose:
            print("SKIP (Swift): %s" % curFuncName)
        continue

    curFuncAttr_end = idc.get_func_attr(curFunc, attr=idc.FUNCATTR_END)
    isValid = not (curFuncAttr_end > lastValidEndAddr)

    if isValid:
        validFunctionsSymbolCount += 1

        isLogCurrent = isVerbose or (curNum % eliteLogPerNum == 0)

        curFuncAttr_start = idc.get_func_attr(curFunc, attr=idc.FUNCATTR_START)
        curFuncSize = curFuncAttr_end - curFuncAttr_start
        curFuncSizeStr = "0x%X" % curFuncSize

        if isLogCurrent:
            print("[%d/%d] addr=%s, name=%s, size=%s" % (curNum, totalFunctionsCount, curFuncAddrStr, curFuncName, curFuncSizeStr))

        curSymbolDict = {
            "name": curFuncName,
            "address": curFuncAddrStr,
            "size": curFuncSizeStr,
        }
        functionsSymbolDictList.append(curSymbolDict)
    else:
        invalidFunctionsSymbolCount += 1

validFunctionsSymbolCount = len(functionsSymbolDictList)
print("validFunctionsSymbolCount=%s" % validFunctionsSymbolCount)
print("skippedSwiftCount (Functions)=%s" % skippedSwiftCount)

logSub("Names Symbols")

funcSymDict_nameKey = {}
funcSymDict_addressKey = {}
for eachFuncSymDict in functionsSymbolDictList:
    eachFuncSymName = eachFuncSymDict["name"]
    eachFuncSymAddrStr = eachFuncSymDict["address"]
    eachFuncSymAddr = int(eachFuncSymAddrStr, base=16)
    funcSymDict_nameKey[eachFuncSymName] = eachFuncSymDict
    funcSymDict_addressKey[eachFuncSymAddr] = eachFuncSymDict

print("len(funcSymDict_nameKey.keys())=%d" % len(funcSymDict_nameKey.keys()))
print("len(funcSymDict_addressKey.keys())=%d" % len(funcSymDict_addressKey.keys()))

totalNamesCount = 0
invalidNameCount = 0
dupInFuncCount = 0
skippedSwiftNameCount = 0
namesSymbolDictList = []

for (nameAddr, nameName) in idautils.Names():
    totalNamesCount += 1
    if nameName and (nameAddr is not None):
        if enableDemangleName:
            nameName = ida_getDemangledName(nameName)

        # ========== 过滤危险 Swift 符号 ==========
        if should_skip_symbol(nameName):
            skippedSwiftNameCount += 1
            if isVerbose:
                print("SKIP Name (Swift): %s" % nameName)
            continue

        isDupNameInFunc = nameName in funcSymDict_nameKey
        isDupAddrInFunc = nameAddr in funcSymDict_addressKey
        if isDupNameInFunc or isDupAddrInFunc:
            dupInFuncCount += 1
            if isVerbose:
                if isDupNameInFunc and isDupAddrInFunc:
                    print("Dup name and address in functions for Names: [0x%X] %s" % (nameAddr, nameName))
                elif isDupNameInFunc:
                    print("Dup name in functions for Names: %s" % nameName)
                elif isDupAddrInFunc:
                    print("Dup address in functions for Names: [0x%X]" % nameAddr)
        else:
            nameAddrStr = "0x%X" % nameAddr
            curNamesSymbolDict = {
                "name": nameName,
                "address": nameAddrStr,
            }
            namesSymbolDictList.append(curNamesSymbolDict)
    else:
        invalidNameCount += 1
        if isVerbose:
            print("Omit: invalid Name for: [0x%X] %s" % (nameAddr, nameName))

namesSymbolCount = len(namesSymbolDictList)
print("namesSymbolCount=%s" % namesSymbolCount)
print("skippedSwiftNameCount (Names)=%s" % skippedSwiftNameCount)

logSub("Merging Symbols")

idaSymbolDictList = functionsSymbolDictList + namesSymbolDictList
totalIdaSymbolCount = len(idaSymbolDictList)
print("totalIdaSymbolCount=%s" % totalIdaSymbolCount)

logMain("Summary Info")

print("Total IDA symbols count: %d" % totalIdaSymbolCount)
print("  Functions symbol count: %d" % validFunctionsSymbolCount)
print("    Total Functions count: %d" % totalFunctionsCount)
print("    Invalid Functions symbol count: %d" % invalidFunctionsSymbolCount)
print("    Skipped dangerous Swift Functions: %d" % skippedSwiftCount)
print("  Names symbol count: %d" % namesSymbolCount)
print("    Total Names count: %d" % totalNamesCount)
print("    Duplicated Names count: %d" % dupInFuncCount)
print("    Invalid Names count: %d" % invalidNameCount)
print("    Skipped dangerous Swift Names: %d" % skippedSwiftNameCount)
print("  Total skipped dangerous Swift symbols: %d" % (skippedSwiftCount + skippedSwiftNameCount))

if isExportToFile:
    outputFullPath = os.path.join(outputFolder, outputFullFilename)
    print("Saving to: %s" % outputFullPath)
    saveJsonToFile(outputFullPath, idaSymbolDictList)
    print("Export complete")
else:
    print("isExportToFile=False, skip writing file")
