// SPDX-License-Identifier: MIT
// Copyright (c) 2026 NovemLaurant
#include "cloud_panel.h"
#include "cloud.h"
#include "imgui.h"
#include <SDL3/SDL.h>
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wincred.h>
#include <algorithm>
#include <chrono>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <future>
#include <vector>

namespace {
namespace fs = std::filesystem;
using Strings = std::vector<std::string>;
enum class Page { Home, Settings, Guide, List, Actions, Apply, Delete };
struct Result {
    std::string message;
    Strings names, dates;
};
struct Api {
    decltype(&cloud_list) list{};
    decltype(&cloud_test) test{};
    decltype(&cloud_download) download{};
    decltype(&cloud_upload) upload{};
    decltype(&cloud_snapshot) snapshot{};
    bool load() {
        static SDL_SharedObject *dll;
        if (!dll) {
            auto root = SDL_GetBasePath();
            if (!root) return false;
            dll = SDL_LoadObject((std::string(root) + "mhgu_cloud.dll").c_str());
        }
        if (!dll) return false;
        list = reinterpret_cast<decltype(list)>(SDL_LoadFunction(dll,"cloud_list"));
        test = reinterpret_cast<decltype(test)>(SDL_LoadFunction(dll,"cloud_test"));
        download = reinterpret_cast<decltype(download)>(SDL_LoadFunction(dll,"cloud_download"));
        upload = reinterpret_cast<decltype(upload)>(SDL_LoadFunction(dll,"cloud_upload"));
        snapshot = reinterpret_cast<decltype(snapshot)>(SDL_LoadFunction(dll,"cloud_snapshot"));
        return list && test && download && upload && snapshot;
    }
};
constexpr wchar_t account[] = L"MHGU-Relink/Cloud/Nutstore";
struct Panel {
    Api api;
    bool visible = false, ready = false, backup = true, initialized = false;
    char user[256]{}, password[256]{};
    std::string system, folder, status, selection;
    fs::path library;
    Page page = Page::Home;
    Strings names, dates;
    std::future<Result> worker;
    bool focus = false, pendingFocus = false;
    void go(Page next) { page = next; pendingFocus = true; }
    void previous() {
        switch (page) {
        case Page::Home: visible = false; break;
        case Page::Delete: case Page::Apply: go(Page::Actions); break;
        case Page::Actions: go(Page::List); break;
        default: go(Page::Home);
        }
    }
} ui;

// Store the app password only in the current user's Windows credential vault.
void load_account() {
    PCREDENTIALW c = nullptr;
    if (!CredReadW(account,CRED_TYPE_GENERIC,0,&c)) return;
    if (c->UserName && c->CredentialBlobSize < sizeof ui.password && c->CredentialBlobSize) {
        WideCharToMultiByte(CP_UTF8,0,c->UserName,-1,ui.user,sizeof ui.user,nullptr,nullptr);
        memcpy(ui.password,c->CredentialBlob,c->CredentialBlobSize);
    }
    CredFree(c);
}
bool remember() {
    wchar_t name[256]{};
    if (!MultiByteToWideChar(CP_UTF8,0,ui.user,-1,name,256)) return false;
    CREDENTIALW c{};
    c.Type = CRED_TYPE_GENERIC;
    c.TargetName = const_cast<wchar_t *>(account);
    c.UserName = name;
    c.Persist = CRED_PERSIST_LOCAL_MACHINE;
    c.CredentialBlob = reinterpret_cast<BYTE *>(ui.password);
    c.CredentialBlobSize = static_cast<DWORD>(strlen(ui.password));
    return CredWriteW(&c,0);
}

std::string stamp() {
    auto now = std::time(nullptr);
    std::tm tm{};
    localtime_s(&tm,&now);
    char date[32]{};
    std::strftime(date,sizeof date,"%Y%m%d_%H%M%S_",&tm);
    return date + std::to_string(std::chrono::system_clock::now().time_since_epoch().count() % 1000000000);
}
enum class Job { Test, List, Backup, Upload, Download, Restore, Remove };
void start(Job job, bool apply = false) {
    const std::string folder = ui.folder, name = ui.selection, save = ui.system;
    const std::string user = ui.user, pass = ui.password;
    bool network = job == Job::Test || job == Job::Upload || job == Job::Download ||
                   (job == Job::List && !folder.empty());
    if (network && (user.empty() || pass.empty())) {
        ui.go(Page::Settings);
        ui.status = "请先填写坚果云邮箱和应用密码";
        return;
    }
    if (job == Job::Test && !remember()) {
        ui.status = "无法保存到 Windows 凭据管理器";
        return;
    }
    const auto path = ui.library;
    const bool backup = ui.backup;
    const auto api = ui.api;
    ui.status = "正在处理，请稍候…";
    if (job == Job::Backup) ui.go(Page::Home);
    if (job == Job::List) {
        ui.names.clear();
        ui.dates.clear();
        ui.go(Page::List);
    } else if (job == Job::Restore || job == Job::Remove || job == Job::Download)
        ui.go(Page::Home);

    try {
    ui.worker = std::async(std::launch::async, [=]() -> Result {
        char error[1024]{};
        auto checked = [&](int rc) {
            if (rc) throw std::runtime_error(error[0] ? error : "云存档操作失败");
        };
        const auto u = user.c_str(), p = pass.c_str(), f = folder.c_str();
        if (job == Job::Test) {
            checked(api.test(u,p,error,sizeof error));
            return {"坚果云连接成功",{},{}};
        }
        if (job == Job::List && !folder.empty()) {
            std::vector<CloudItem> rows(500);
            int count = 0;
            checked(api.list(u,p,f,rows.data(),static_cast<int>(rows.size()),&count,error,sizeof error));
            Result out;
            for (int i = 0; i < count; i++) {
                out.names.emplace_back(rows[i].name);
                out.dates.emplace_back(rows[i].modified);
            }
            return out;
        }
        fs::create_directories(path);
        if (job == Job::List) {
            std::vector<std::pair<fs::file_time_type,std::string>> files;
            for (const auto &e : fs::directory_iterator(path))
                if (e.is_regular_file() && !e.is_symlink() && e.path().extension() == ".zip")
                    files.emplace_back(e.last_write_time(),e.path().filename().u8string());
            std::sort(files.rbegin(),files.rend());
            Result out;
            for (const auto &entry : files) out.names.push_back(entry.second);
            return out;
        }
        auto snapshot = [&](const std::string &src, const std::string &dest) {
            checked(api.snapshot(0,src.c_str(),dest.c_str(),nullptr,error,sizeof error));
        };
        std::string tag = stamp();
        auto safety = (path/("backup_"+tag+".zip")).u8string();
        if (job == Job::Backup || job == Job::Upload) {
            std::string title = "MHGU_"+tag+".zip";
            snapshot(save,(path/title).u8string());
            if (job == Job::Backup) return {"已备份到本地",{},{}};
            checked(api.upload(u,p,"MHGU",save.c_str(),nullptr,title.c_str(),error,sizeof error));
            return {"已备份、上传并回读校验",{},{}};
        }
        fs::path archive;
        if (job == Job::Download) {
            // A remote filename never becomes a local path.
            archive = path/("from_"+folder+"_"+tag+".zip");
            auto temporary = path/("download_"+tag+".tmp");
            struct Cleanup { fs::path file; ~Cleanup() { std::error_code ec; fs::remove(file,ec); } };
            checked(api.download(u,p,f,name.c_str(),temporary.u8string().c_str(),save.c_str(),error,sizeof error));
            Cleanup cleanup{temporary};
            snapshot(temporary.u8string(),archive.u8string());
            if (!apply) return {"已下载到本地存档",{},{}};
        } else {
            auto local = fs::u8path(name);
            if (local.has_parent_path() || local.extension() != ".zip")
                throw std::runtime_error("本地文件名无效");
            archive = path/local;
            if (job == Job::Remove) {
                if (!fs::remove(archive)) throw std::runtime_error("找不到本地文件");
                return {"已删除本地 ZIP",{},{}};
            }
        }
        checked(api.snapshot(1,save.c_str(),archive.u8string().c_str(),
                             backup ? safety.c_str() : nullptr,error,sizeof error));
        return {"已覆盖并校验，请从标题界面重新读取存档",{},{}};
    });
    } catch (const std::exception &e) { ui.status = e.what(); }
}
void list(const char *folder) { ui.folder = folder; start(Job::List); }
bool button(const char *text) {
    bool hit = ImGui::Button(text,ImVec2(-1,ImGui::GetFrameHeight()*1.35f));
    if (ui.focus) { ImGui::SetItemDefaultFocus(); ImGui::SetKeyboardFocusHere(-1); ui.focus = false; }
    return hit;
}
void draw_page() {
    switch (ui.page) {
    case Page::Home:
        if (ImGui::BeginTable("cloud-columns",2,ImGuiTableFlags_SizingStretchSame)) {
            ImGui::TableNextColumn();
            ImGui::TextUnformatted("选择云存档来源");
            if (button("MHGU   ·   Switch")) list("MHGU");
            if (button("MHXX   ·   3DS")) list("MHXX");
            if (button("本地存档")) list("");
            ImGui::TableNextColumn();
            ImGui::TextUnformatted("存档操作");
            if (button("备份与上传")) start(Job::Upload);
            if (button("连接设置")) ui.go(Page::Settings);
            if (button("使用说明")) ui.go(Page::Guide);
            if (button("返回游戏")) ui.visible = false;
            ImGui::EndTable();
        }
        break;
    case Page::Guide:
        ImGui::TextWrapped("1   在坚果云网页版进入账户信息 → 安全选项 → 第三方应用管理。");
        ImGui::TextWrapped("2   添加 MHGU CLOUD 并生成应用密码，在连接设置填写邮箱和应用密码，保存并测试。");
        ImGui::TextWrapped("3   上传至 /MH存档/MHGU 。下载 /MH存档/MHXX 中的存档会使用本机 MHGU 存档转换。");
        ImGui::TextWrapped("4   先在本机建立存档。覆盖前请回到标题界面，三个角色槽会一起替换。");
        break;
    case Page::Settings:
        ImGui::InputText("坚果云邮箱",ui.user,sizeof ui.user);
        ImGui::InputText("应用密码（可见）",ui.password,sizeof ui.password);
        if (ImGui::Checkbox("覆盖前备份原档",&ui.backup)) {
            DWORD enabled = ui.backup ? 1 : 0;
            if (RegSetKeyValueW(HKEY_CURRENT_USER,L"Software\\MHGU-Relink\\Cloud",L"Backup",REG_DWORD,
                                &enabled,sizeof enabled) != ERROR_SUCCESS) ui.status = "备份设置仅本次有效";
        }
        if (button("保存并测试连接")) start(Job::Test);
        if (button("清除已存凭据")) {
            if (CredDeleteW(account,CRED_TYPE_GENERIC,0) || GetLastError()==ERROR_NOT_FOUND) {
                SecureZeroMemory(ui.password,sizeof ui.password);
                SecureZeroMemory(ui.user,sizeof ui.user);
                ui.status = "已清除凭据";
            } else ui.status = "清除失败，请检查 Windows 凭据管理器";
        }
        break;
    case Page::List:
        if (ui.folder.empty() && button("备份当前存档")) start(Job::Backup);
        if (button("刷新列表")) start(Job::List);
        for (size_t i=0;i<ui.names.size();++i) {
            ImGui::PushID(static_cast<int>(i));
            if (button(ui.names[i].c_str())) { ui.selection = ui.names[i]; ui.go(Page::Actions); }
            if (i<ui.dates.size()) ImGui::TextUnformatted(ui.dates[i].c_str());
            ImGui::PopID();
        }
        break;
    case Page::Actions:
        ImGui::TextWrapped("%s",ui.selection.c_str());
        if (button("返回列表")) ui.previous();
        if (!ui.folder.empty() && button("仅下载到本地")) start(Job::Download);
        if (button(ui.folder.empty()?"覆盖本地存档":"下载并覆盖")) ui.go(Page::Apply);
        if (ui.folder.empty() && button("删除本地 ZIP")) ui.go(Page::Delete);
        break;
    case Page::Apply:
        ImGui::TextWrapped("请先回到游戏标题界面。三个角色槽将被替换。%s",
                           ui.backup?"将备份当前存档。":"已关闭覆盖前备份。");
        ImGui::TextWrapped("%s",ui.selection.c_str());
        if (button("取消")) ui.previous();
        if (button("确认覆盖")) start(ui.folder.empty()?Job::Restore:Job::Download,true);
        break;
    case Page::Delete:
        ImGui::TextWrapped("删除本地存档 %s ？",ui.selection.c_str());
        if (button("取消")) ui.previous();
        if (button("确认删除")) start(Job::Remove);
        break;
    }
}
} // namespace

bool cloud_visible() { return ui.visible; }
void cloud_hide() { ui.visible = false; }
void cloud_open(const std::string &system) {
    ui.visible = true;
    if (ui.worker.valid()) return;
    ui.system = system;
    ui.library = fs::u8path(system).parent_path().parent_path()/"MHGUCloud"/"archives";
    ui.ready = ui.api.load();
    if (!ui.initialized) {
        load_account();
        DWORD enabled = 1, size = sizeof enabled;
        if (RegGetValueW(HKEY_CURRENT_USER,L"Software\\MHGU-Relink\\Cloud",L"Backup",RRF_RT_REG_DWORD,
                         nullptr,&enabled,&size) == ERROR_SUCCESS) ui.backup = enabled != 0;
        ui.initialized = true;
    }
    ui.status = ui.ready ? "请在游戏标题界面覆盖存档" : "无法加载 mhgu_cloud.dll，请检查版本";
    ui.go(Page::Home);
}
void cloud_draw(bool back) {
    using namespace ImGui;
    if (ui.worker.valid() && ui.worker.wait_for(std::chrono::seconds(0)) == std::future_status::ready) {
        try {
            auto result = ui.worker.get();
            if (ui.page == Page::List && result.message.empty()) {
                ui.names = std::move(result.names);
                ui.dates = std::move(result.dates);
                ui.status = "共 " + std::to_string(ui.names.size()) + " 个存档";
            } else ui.status = std::move(result.message);
        } catch (const std::exception &e) { ui.status = e.what(); }
    }
    if (back && !ui.worker.valid()) { ui.previous(); if (!ui.visible) return; }
    auto vp = GetMainViewport();
    SetNextWindowPos(vp->GetCenter(),ImGuiCond_Always,ImVec2(.5f,.5f));
    SetNextWindowSize(ImVec2(std::min(vp->WorkSize.x*.93f,GetFontSize()*52),vp->WorkSize.y*.86f));
    PushStyleColor(ImGuiCol_WindowBg,IM_COL32(16,24,21,255));
    PushStyleColor(ImGuiCol_Border,IM_COL32(210,174,97,255));
    PushStyleColor(ImGuiCol_Button,IM_COL32(37,58,47,255));
    PushStyleColor(ImGuiCol_ButtonHovered,IM_COL32(101,77,36,255));
    PushStyleColor(ImGuiCol_ButtonActive,IM_COL32(135,98,37,255));
    PushStyleColor(ImGuiCol_Text,IM_COL32(249,249,244,255));
    Begin("MHGU CLOUD###relink-cloud",nullptr,ImGuiWindowFlags_NoDecoration|ImGuiWindowFlags_NoSavedSettings);
    TextUnformatted("MHGU CLOUD");
    Separator();
    BeginDisabled(ui.worker.valid());
    ui.focus = ui.pendingFocus;
    ui.pendingFocus = false;
    PushID(static_cast<int>(ui.page));
    if (BeginChild("cloud-page",ImVec2(0,-GetFrameHeightWithSpacing()*2.5f))) {
        if (ui.ready) draw_page();
    }
    EndChild();
    PopID();
    Separator();
    TextWrapped("%s",ui.status.c_str());
    if (button("返回    B / Esc") && !ui.worker.valid()) ui.previous();
    EndDisabled();
    End();
    PopStyleColor(6);
}
