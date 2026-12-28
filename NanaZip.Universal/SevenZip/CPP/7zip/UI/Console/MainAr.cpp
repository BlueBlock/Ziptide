// MainAr.cpp

#include "StdAfx.h"

#ifdef _WIN32
#include "../../../../C/DllSecur.h"
#endif
#include "../../../../C/CpuArch.h"

#include "../../../Common/MyException.h"
#include "../../../Common/StdOutStream.h"

#include "../../../Windows/ErrorMsg.h"
#include "../../../Windows/NtCheck.h"

#include "../Common/ArchiveCommandLine.h"
#include "../Common/ExitCode.h"

#include "ConsoleClose.h"

// **************** NanaZip Modification Start ****************
#include <K7Base.h>
#ifndef _WIN32
#include <Mile.Project.Version.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <vector>
#include <string>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#endif
// **************** NanaZip Modification End ****************

using namespace NWindows;

extern
CStdOutStream *g_StdStream;
CStdOutStream *g_StdStream = NULL;
extern
CStdOutStream *g_ErrStream;
CStdOutStream *g_ErrStream = NULL;

extern int Main2(
  #ifndef _WIN32
  int numArgs, char *args[]
  #endif
);

static const char * const kException_CmdLine_Error_Message = "Command Line Error:";
static const char * const kExceptionErrorMessage = "ERROR:";
static const char * const kUserBreakMessage  = "Break signaled";
static const char * const kMemoryExceptionMessage = "ERROR: Can't allocate required memory!";
static const char * const kUnknownExceptionMessage = "Unknown Error";
static const char * const kInternalExceptionMessage = "\n\nInternal Error #";

static void FlushStreams()
{
  if (g_StdStream)
    g_StdStream->Flush();
}

static void PrintError(const char *message)
{
  FlushStreams();
  if (g_ErrStream)
    *g_ErrStream << "\n\n" << message << endl;
}

#if defined(_WIN32) && defined(_UNICODE) && !defined(_WIN64) && !defined(UNDER_CE)
#define NT_CHECK_FAIL_ACTION *g_StdStream << "Unsupported Windows version"; return NExitCode::kFatalError;
#endif

static inline bool CheckIsa()
{
  // __try
  {
    // some compilers (e2k) support SSE/AVX, but cpuid() can be unavailable or return lower isa support
#ifdef MY_CPU_X86_OR_AMD64
    #if 0 && (defined(__AVX512F__) && defined(__AVX512VL__))
      if (!CPU_IsSupported_AVX512F_AVX512VL())
        return false;
    #elif defined(__AVX2__)
      if (!CPU_IsSupported_AVX2())
        return false;
    #elif defined(__AVX__)
      if (!CPU_IsSupported_AVX())
        return false;
    #elif defined(__SSE2__) && !defined(MY_CPU_AMD64) || defined(_M_IX86_FP) && (_M_IX86_FP >= 2)
      if (!CPU_IsSupported_SSE2())
        return false;
    #elif defined(__SSE__) && !defined(MY_CPU_AMD64) || defined(_M_IX86_FP) && (_M_IX86_FP >= 1)
      if (!CPU_IsSupported_SSE() ||
          !CPU_IsSupported_CMOV())
        return false;
    #endif
#endif
    /*
    __asm
    {
      _emit 0fH
      _emit 038H
      _emit 0cbH
      _emit (0c0H + 0 * 8 + 0)
    }
    */
    return true;
  }
  /*
  __except (EXCEPTION_EXECUTE_HANDLER)
  {
    return false;
  }
  */
}

#ifndef _WIN32
static std::string GetPosixSelfExePath(const char* argv0)
{
#if defined(__linux__)
    char buf[PATH_MAX];
    const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0)
    {
        buf[n] = '\0';
        return std::string(buf);
    }
#elif defined(__APPLE__)
    uint32_t sz = 0;
    _NSGetExecutablePath(NULL, &sz);
    if (sz > 0)
    {
        std::string raw(sz, '\0');
        if (_NSGetExecutablePath(raw.data(), &sz) == 0)
        {
            char resolved[PATH_MAX];
            if (::realpath(raw.c_str(), resolved) != NULL)
            {
                return std::string(resolved);
            }
            return std::string(raw.c_str());
        }
    }
#endif
    return argv0 ? std::string(argv0) : std::string("ziptide");
}

static bool TryExecZiptideTui(int numArgs, char* args[], bool explicitBrowse)
{
    const std::string selfPath = GetPosixSelfExePath(numArgs > 0 ? args[0] : "ziptide");
    std::string siblingTui;
    const size_t slash = selfPath.find_last_of('/');
    if (slash != std::string::npos)
    {
        siblingTui = selfPath.substr(0, slash + 1) + "ziptide-tui";
    }

    const bool hasSibling = !siblingTui.empty() && ::access(siblingTui.c_str(), X_OK) == 0;
    if (!explicitBrowse && !hasSibling)
    {
        return false;
    }

    std::vector<std::string> execArgs;
    execArgs.push_back(hasSibling ? siblingTui : std::string("ziptide-tui"));
    execArgs.push_back("--engine");
    execArgs.push_back(selfPath);
    if (explicitBrowse)
    {
        for (int i = 2; i < numArgs; ++i)
        {
            execArgs.push_back(args[i]);
        }
    }

    std::vector<char*> cArgs;
    cArgs.reserve(execArgs.size() + 1);
    for (auto& s : execArgs)
    {
        cArgs.push_back(s.data());
    }
    cArgs.push_back(NULL);

    if (hasSibling)
    {
        ::execv(siblingTui.c_str(), cArgs.data());
    }
    else
    {
        ::execvp("ziptide-tui", cArgs.data());
    }
    return false;
}
#endif

// **************** NanaZip Modification Start ****************
void NanaZipInitialize()
{
    if (MO_RESULT_SUCCESS_OK != ::K7BaseInitialize())
    {
        ::FlushStreams();
        *g_ErrStream
            << "K7BaseInitialize Failed";
#ifndef _WIN32
        const char* posixErr = ::K7BasePosixGetInitError();
        if (posixErr && *posixErr)
        {
            *g_ErrStream << ": " << posixErr;
        }
#endif
        *g_ErrStream
            << ::endl;
#ifdef _WIN32
        ::ExitProcess(1);
#else
        ::exit(1);
#endif
    }

    if (MO_RESULT_SUCCESS_OK != ::K7BaseDisableDynamicCodeGeneration())
    {
        ::FlushStreams();
        *g_ErrStream
            << "K7BaseDisableDynamicCodeGeneration Failed"
            << ::endl;
    }

#ifdef _WIN32
    if (K7_BASE_SANDBOX_MODE_DISABLED == ::K7BaseGetSandboxModePolicy())
    {
        if (MO_RESULT_SUCCESS_OK != ::K7BaseDisableChildProcessCreation())
        {
            ::FlushStreams();
            *g_ErrStream
                << "K7BaseDisableChildProcessCreation Failed"
                << ::endl;
        }
    }
#else
    if (MO_RESULT_SUCCESS_OK != ::K7BaseDisableChildProcessCreation())
    {
        ::FlushStreams();
        *g_ErrStream
            << "K7BaseDisableChildProcessCreation Failed"
            << ::endl;
    }
#endif
}
// **************** NanaZip Modification End ****************

int Z7_CDECL main
(
  #ifndef _WIN32
  int numArgs, char *args[]
  #endif
)
{
  g_ErrStream = &g_StdErr;
  g_StdStream = &g_StdOut;

  // #if (defined(_MSC_VER) && defined(_M_IX86))
  if (!CheckIsa())
  {
    PrintError("ERROR: processor doesn't support required ISA extension");
    return NExitCode::kFatalError;
  }
  // #endif

  NT_CHECK

  // **************** NanaZip Modification Start ****************
#ifndef _WIN32
  // Check enterprise policy fail-closed BEFORE handing off `ziptide browse` or
  // interactive no-args TTY launch to `ziptide-tui` (prior to seccomp blocking execve).
  if ((numArgs >= 2 && strcmp(args[1], "browse") == 0) ||
      (numArgs == 1 && ::isatty(STDIN_FILENO) && ::isatty(STDOUT_FILENO)))
  {
    if (MO_RESULT_SUCCESS_OK != ::K7BaseInitialize())
    {
      ::FlushStreams();
      *g_ErrStream << "K7BaseInitialize Failed";
      const char* posixErr = ::K7BasePosixGetInitError();
      if (posixErr && *posixErr)
      {
        *g_ErrStream << ": " << posixErr;
      }
      *g_ErrStream << ::endl;
      ::exit(1);
    }
    const bool explicitBrowse = (numArgs >= 2 && strcmp(args[1], "browse") == 0);
    TryExecZiptideTui(numArgs, args, explicitBrowse);
    if (explicitBrowse)
    {
      *g_ErrStream
          << "ERROR: ziptide-tui was not found alongside ziptide or on PATH."
          << ::endl;
      return NExitCode::kFatalError;
    }
  }
#endif
  ::NanaZipInitialize();
#ifndef _WIN32
  if (numArgs >= 2)
  {
    if (numArgs == 2 &&
        (strcmp(args[1], "--version") == 0 || strcmp(args[1], "-V") == 0))
    {
      *g_StdStream
          << "Ziptide " MILE_PROJECT_VERSION_UTF8_STRING " (" MY_CPU_NAME ")"
          << endl;
      return 0;
    }
    if (strcmp(args[1], "--policy-status") == 0)
    {
      MO_BOOL jsonMode = MO_FALSE;
      if (numArgs == 3 && strcmp(args[2], "--json") == 0)
      {
        jsonMode = MO_TRUE;
      }
      else if (numArgs > 2)
      {
        *g_ErrStream << "Usage: ziptide --policy-status [--json]" << endl;
        return NExitCode::kUserError;
      }
      ::K7BasePosixPrintPolicyStatus(jsonMode);
      return 0;
    }
  }
#endif
  // **************** NanaZip Modification End ****************

  NConsoleClose::CCtrlHandlerSetter ctrlHandlerSetter;
  int res = 0;

  try
  {
    #ifdef _WIN32
    My_SetDefaultDllDirectories();
    #endif

    res = Main2(
    #ifndef _WIN32
    numArgs, args
    #endif
    );
  }
  catch(const CNewException &)
  {
    PrintError(kMemoryExceptionMessage);
    return (NExitCode::kMemoryError);
  }
/*
  catch(const NConsoleClose::CCtrlBreakException &)
  {
    PrintError(kUserBreakMessage);
    return (NExitCode::kUserBreak);
  }
*/
  catch(const CMessagePathException &e)
  {
    PrintError(kException_CmdLine_Error_Message);
    if (g_ErrStream)
      *g_ErrStream << e << endl;
    return (NExitCode::kUserError);
  }
  catch(const CSystemException &systemError)
  {
    if (systemError.ErrorCode == E_OUTOFMEMORY)
    {
      PrintError(kMemoryExceptionMessage);
      return (NExitCode::kMemoryError);
    }
    if (systemError.ErrorCode == E_ABORT)
    {
      PrintError(kUserBreakMessage);
      return (NExitCode::kUserBreak);
    }
    if (g_ErrStream)
    {
      PrintError("System ERROR:");
      *g_ErrStream << NError::MyFormatMessage(systemError.ErrorCode) << endl;
    }
    return (NExitCode::kFatalError);
  }
  catch(NExitCode::EEnum exitCode)
  {
    FlushStreams();
    if (g_ErrStream)
      *g_ErrStream << kInternalExceptionMessage << exitCode << endl;
    return (exitCode);
  }
  catch(const UString &s)
  {
    if (g_ErrStream)
    {
      PrintError(kExceptionErrorMessage);
      *g_ErrStream << s << endl;
    }
    return (NExitCode::kFatalError);
  }
  catch(const AString &s)
  {
    if (g_ErrStream)
    {
      PrintError(kExceptionErrorMessage);
      *g_ErrStream << s << endl;
    }
    return (NExitCode::kFatalError);
  }
  catch(const char *s)
  {
    if (g_ErrStream)
    {
      PrintError(kExceptionErrorMessage);
      *g_ErrStream << s << endl;
    }
    return (NExitCode::kFatalError);
  }
  catch(const wchar_t *s)
  {
    if (g_ErrStream)
    {
      PrintError(kExceptionErrorMessage);
      *g_ErrStream << s << endl;
    }
    return (NExitCode::kFatalError);
  }
  catch(int t)
  {
    if (g_ErrStream)
    {
      FlushStreams();
      *g_ErrStream << kInternalExceptionMessage << t << endl;
      return (NExitCode::kFatalError);
    }
  }
  catch(...)
  {
    PrintError(kUnknownExceptionMessage);
    return (NExitCode::kFatalError);
  }

  return res;
}
