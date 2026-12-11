#include <windows.h>
#include <GameInput.h>
#include <XAsync.h>
#include <XTaskQueue.h>
#include <httpClient/httpClient.h>
#include <cstdio>
#include <cstring>
#include <cstdlib>

static void check(HRESULT hr, const char* operation) {
    if (FAILED(hr)) {
        std::fprintf(stderr, "%s: HRESULT 0x%08lX\n", operation, static_cast<unsigned long>(hr));
        std::fflush(stderr);
        std::exit(1);
    }
}

int main(int argc, char** argv) {
    if (argc != 2) return 2; // localhost endpoint supplied by test runner
    IGameInput* input = nullptr;
    check(GameInputCreate(&input), "GameInputCreate");
    if (!input) return 3;
    auto a = input->GetCurrentTimestamp();
    Sleep(5);
    auto b = input->GetCurrentTimestamp();
    input->Release();
    if (b <= a) return 4;
    std::puts("GameInput v0 direct ordinal import and timestamp passed.");
    std::fflush(stdout);
    if (std::strcmp(argv[1], "--input-only") == 0) return 0;
    static_assert(sizeof(XAsyncBlock) == 56);
    // Resolve XAsync and queue operations from the same public MIT library
    // that owns the HTTP objects. GDK types are used at the call boundary.
    HMODULE provider = GetModuleHandleW(L"libHttpClient.dll");
    if (!provider) return 8;
    auto queueCreate = reinterpret_cast<decltype(&XTaskQueueCreate)>(GetProcAddress(provider, "XTaskQueueCreate"));
    auto queueTerminate = reinterpret_cast<decltype(&XTaskQueueTerminate)>(GetProcAddress(provider, "XTaskQueueTerminate"));
    auto queueClose = reinterpret_cast<decltype(&XTaskQueueCloseHandle)>(GetProcAddress(provider, "XTaskQueueCloseHandle"));
    auto asyncStatus = reinterpret_cast<decltype(&XAsyncGetStatus)>(GetProcAddress(provider, "XAsyncGetStatus"));
    if (!queueCreate || !queueTerminate || !queueClose || !asyncStatus) return 9;
    XTaskQueueHandle queue = nullptr;
    check(queueCreate(XTaskQueueDispatchMode::ThreadPool,
                      XTaskQueueDispatchMode::ThreadPool, &queue), "XTaskQueueCreate");
    std::puts("Provider-owned task queue created through the public GDK declarations.");
    std::fflush(stdout);
    check(HCInitialize(nullptr), "HCInitialize");
    const char* version = nullptr;
    auto getVersion = reinterpret_cast<decltype(&HCGetLibVersion)>(GetProcAddress(provider, "HCGetLibVersion"));
    if (!getVersion) return 10;
    check(getVersion(&version), "HCGetLibVersion");
    std::printf("Public provider HTTP version: %s\n", version);
    std::fflush(stdout);
    HCCallHandle handle = nullptr;
    check(HCHttpCallCreate(&handle), "HCHttpCallCreate");
    const char* body = "hivor-gdk-pc-contract";
    check(HCHttpCallRequestSetUrl(handle, "POST", argv[1]), "HCHttpCallRequestSetUrl");
    check(HCHttpCallRequestSetRequestBodyString(handle, body), "HCHttpCallRequestSetRequestBodyString");
    check(HCHttpCallRequestSetTimeout(handle, 5), "HCHttpCallRequestSetTimeout");
    check(HCHttpCallRequestSetRetryAllowed(handle, false), "HCHttpCallRequestSetRetryAllowed");
    check(HCHttpCallRequestSetHeader(handle, "Content-Type", "text/plain", false), "HCHttpCallRequestSetHeader");
    auto duplicate = HCHttpCallDuplicateHandle(handle);
    if (!duplicate) return 5;
    check(HCHttpCallCloseHandle(duplicate), "HCHttpCallCloseHandle duplicate");
    const char* url = nullptr;
    check(HCHttpCallGetRequestUrl(handle, &url), "HCHttpCallGetRequestUrl");
    if (!url || std::strcmp(url, argv[1])) return 6;
    XAsyncBlock async{};
    async.queue = queue;
    check(HCHttpCallPerformAsync(handle, &async), "HCHttpCallPerformAsync");
    check(asyncStatus(&async, true), "XAsyncGetStatus");
    HRESULT network = E_FAIL;
    uint32_t platform = 0;
    check(HCHttpCallResponseGetNetworkErrorCode(handle, &network, &platform), "network status");
    check(network, "HTTP network result");
    uint32_t code = 0;
    check(HCHttpCallResponseGetStatusCode(handle, &code), "HTTP status");
    const char* response = nullptr;
    check(HCHttpCallResponseGetResponseString(handle, &response), "HTTP response");
    if (code != 200 || !response || std::strcmp(response, body)) return 7;
    check(HCHttpCallCloseHandle(handle), "HCHttpCallCloseHandle");
    XAsyncBlock cleanup{};
    cleanup.queue = queue;
    check(HCCleanupAsync(&cleanup), "HCCleanupAsync");
    check(asyncStatus(&cleanup, true), "cleanup status");
    check(queueTerminate(queue, true, nullptr, nullptr), "XTaskQueueTerminate");
    queueClose(queue);
    std::puts("Independent GDK-name bridge, XAsync, queue, response and cleanup passed using public GDK declarations.");
    return 0;
}
