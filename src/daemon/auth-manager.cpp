/**
 * Copyright (c) 2022 ~ 2023 KylinSec Co., Ltd.
 * kiran-authentication-service is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 *
 * Author:     tangjie02 <tangjie02@kylinos.com.cn>
 */

#include <pwd.h>
#include <QDBusInterface>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusReply>
#include <QDBusServiceWatcher>
#include <QDir>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMetaEnum>
#include <QSettings>
#include <QTime>

#include "auth-config.h"
#include "auth-manager.h"
#include "auth_manager_adaptor.h"
#include "auxiliary.h"
#include "config-daemon.h"
#include "device/device-adaptor-factory.h"
#include "error.h"
#include "kas-authentication-i.h"
#include "lib/utils.h"
#include "logging-category.h"
#include "proxy/dbus-daemon-proxy.h"
#include "proxy/polkit-proxy.h"
#include "qt5-log-i.h"
#include "session.h"
#include "user-manager.h"

#define AUTH_USER_ADMIN "com.kylinsec.kiran.authentication.user-administration"

namespace Kiran
{
// 会话ID的最大值
#define MAX_SESSION_ID 10000
// 会话数量上限，避免单个用户创建大量会话耗尽服务资源
#define MAX_SESSIONS_TOTAL 1024
#define MAX_SESSIONS_PER_UID 64
AuthManager::AuthManager(UserManager *userManager, AuthConfig *authConfig)
    : m_authConfig(authConfig),
      m_userManager(userManager)
{
    this->m_dbusAdaptor = new AuthManagerAdaptor(this);
    this->m_serviceWatcher = new QDBusServiceWatcher(this);
}

AuthManager *AuthManager::m_instance = nullptr;

void AuthManager::globalInit(UserManager *userManager, AuthConfig *authConfig)
{
    m_instance = new AuthManager(userManager, authConfig);
    m_instance->init();
}

int AuthManager::getAuthMode()
{
    return m_authConfig->getAuthMode();
}

int AuthManager::getMaxFailures()
{
    return m_authConfig->getMaxFailures();
}

QDBusObjectPath AuthManager::CreateSession(const QString &username, int timeout, int authApp, const QString &pamService)
{
    auto service = this->message().service();
    auto callerUID = DBusDaemonProxy::getDefault()->getConnectionUnixUser(this->message());
    if (callerUID < 0)
    {
        KLOG_WARNING() << "create session failed: can't get caller uid for" << service;
        DBUS_ERROR_REPLY_WITH_RET(QDBusObjectPath(),
                                  QDBusError::AccessDenied,
                                  KADErrorCode::ERROR_FAILED);
    }
    auto uid = static_cast<uint32_t>(callerUID);

    // 用户名为空表示不预先指定认证目标用户（由认证结果决定），此时跳过存在性校验
    if (!username.isEmpty() && getpwnam(username.toStdString().c_str()) == nullptr)
    {
        KLOG_WARNING() << "create session failed: user not found" << username;
        DBUS_ERROR_REPLY_WITH_RET(QDBusObjectPath(),
                                  QDBusError::InvalidArgs,
                                  KADErrorCode::ERROR_INVALID_ARGUMENT);
    }

    if (!this->checkSessionQuota(uid))
    {
        KLOG_WARNING() << "create session failed: session quota exceeded for uid" << uid;
        DBUS_ERROR_REPLY_WITH_RET(QDBusObjectPath(),
                                  QDBusError::LimitsExceeded,
                                  KADErrorCode::ERROR_SESSION_EXCEED_MAX_SESSION_NUM);
    }

    auto sessionID = this->generateSessionID();
    if (sessionID < 0)
    {
        KLOG_WARNING() << "create session error,generate session id failed";
        DBUS_ERROR_REPLY_WITH_RET(QDBusObjectPath(),
                                  QDBusError::LimitsExceeded,
                                  KADErrorCode::ERROR_SESSION_EXCEED_MAX_SESSION_NUM);
    }

    this->m_serviceWatcher->addWatchedService(service);

    auto session = new Session(sessionID,
                               service,
                               uid,
                               pamService,
                               username,
                               (KADAuthApplication)authApp,
                               this);
    this->m_sessions.insert(sessionID, session);

    KLOG_DEBUG() << QString("create session user(%1) timeout(%2) app type(%3) for %4 -> session(%5)")
                        .arg(username)
                        .arg(timeout)
                        .arg(authApp)
                        .arg(service)
                        .arg(sessionID);

    return QDBusObjectPath(session->getObjectPath());
}

void AuthManager::DestroySession(uint sessionID)
{
    auto session = this->m_sessions.value(sessionID, nullptr);
    if (!session)
    {
        KLOG_WARNING() << "destory session error,can't find session" << sessionID;
        return;
    }

    // 只有会话创建者可以销毁会话，避免其他用户跨会话调用造成拒绝服务
    if (session->getServiceName() != this->message().service())
    {
        KLOG_WARNING() << "destroy session" << sessionID << "denied for caller"
                       << this->message().service() << "owner is"
                       << session->getServiceName();
        DBUS_ERROR_REPLY_AND_RET(QDBusError::AccessDenied, KADErrorCode::ERROR_FAILED);
    }

    destroySessionInternal(sessionID);
}

void AuthManager::destroySessionInternal(uint sessionID)
{
    auto session = this->m_sessions.value(sessionID, nullptr);
    RETURN_IF_TRUE(!session);

    KLOG_DEBUG() << sessionID << "destory session";
    this->m_sessions.remove(sessionID);
    session->StopAuth();
    delete session;
}

bool AuthManager::checkSessionQuota(uint32_t uid)
{
    if (this->m_sessions.size() >= MAX_SESSIONS_TOTAL)
    {
        return false;
    }

    uint32_t count = 0;
    for (auto session : this->m_sessions)
    {
        if (session->getCreatorUID() == uid)
        {
            ++count;
        }
    }
    return count < MAX_SESSIONS_PER_UID;
}

QString AuthManager::GetDriversForType(int authType)
{
    return DeviceAdaptorFactory::getInstance()->getDriversForType(authType);
}

QDBusObjectPath AuthManager::FindUserByID(qulonglong uid)
{
    auto pwent = getpwuid(uid);
    if (!pwent)
    {
        DBUS_ERROR_REPLY_WITH_RET(QDBusObjectPath(),
                                  QDBusError::InvalidArgs,
                                  KADErrorCode::ERROR_FAILED);
    }
    return this->FindUserByName(pwent->pw_name);
}

QDBusObjectPath AuthManager::FindUserByName(const QString &userName)
{
    auto user = this->m_userManager->findUser(userName);
    if (!user)
    {
        DBUS_ERROR_REPLY_WITH_RET(QDBusObjectPath(),
                                  QDBusError::InvalidArgs,
                                  KADErrorCode::ERROR_FAILED);
    }
    return QDBusObjectPath(user->getObjectPath());
}

QString AuthManager::GetDevicesForType(int authType)
{
    return DeviceAdaptorFactory::getInstance()->getDeivcesForType(authType);
}

QString AuthManager::GetDefaultDeviceID(int authType)
{
    return m_authConfig->getDefaultDeviceID((KADAuthType)authType);
}

CHECK_AUTH_WITH_2ARGS(AuthManager, SetDefaultDeviceID, onSetDefaultDeviceID, AUTH_USER_ADMIN, int, const QString &);

void AuthManager::onSetDefaultDeviceID(const QDBusMessage &message, int authType, const QString &deviceID)
{
    applyDefaultDeviceID(authType, deviceID);

    auto replyMessage = message.createReply();
    QDBusConnection::systemBus().send(replyMessage);
}

void AuthManager::applyDefaultDeviceID(int authType, const QString &deviceID)
{
    auto oldDeviceID = this->GetDefaultDeviceID(authType);
    RETURN_IF_TRUE(deviceID == oldDeviceID);

    m_authConfig->setDefaultDeviceID((KADAuthType)authType, deviceID);
}

bool AuthManager::GetAuthTypeEnabled(int authType)
{
    return m_authConfig->getAuthTypeEnable((KADAuthType)authType);
}

bool AuthManager::GetAuthTypeEnabledForApp(int authType, int authApp)
{
    return m_authConfig->getAuthTypeEnabledForApp((KADAuthType)authType, (KADAuthApplication)authApp);
}

/// @brief 通过认证应用枚举获取支持的认证类型或认证顺序
/// @param authApp 应用程序所属的认证应用类型
/// @return 认证类型列表(顺序与驱动上报顺序一致,密码在末尾)
QList<int> AuthManager::GetAuthTypeByApp(int32_t authApp)
{
    return GetAuthTypeByAppEx(authApp, QString());
}

/// @brief 带会话上下文获取支持的认证类型（SSH 白名单等）
QList<int> AuthManager::GetAuthTypeByAppEx(int32_t authApp, const QString &extraInfo)
{
    KLOG_INFO() << "GetAuthTypeByAppEx: authApp:" << authApp
                << "extra_info_empty:" << extraInfo.isEmpty();

    // 候选认证方式:驱动支持的类型 + 密码
    // (密码无驱动,不会出现在 getSupportedAuthTypes 中;是否提供由配置决定,默认开启)
    QList<int> candidates = DeviceAdaptorFactory::getInstance()->getSupportedAuthTypes(extraInfo);
    candidates << KAD_AUTH_TYPE_PASSWORD;

    // MFA 关闭时 work_mode 仅为密码,Soft* 驱动均不上报,用于下方密码回退判定。
    bool hasSoftMfaFactor = false;
    for (int authType : candidates)
    {
        if (authType == KAD_AUTH_TYPE_SOFT_FACE || authType == KAD_AUTH_TYPE_SOFT_CODE ||
            authType == KAD_AUTH_TYPE_SOFT_CODE_NO_CAMERA)
        {
            hasSoftMfaFactor = true;
            break;
        }
    }

    // 统一过滤:没有驱动或配置中未启用(含未对该应用启用)的类型不提供
    const auto enabledAuthTypes = m_authConfig->getAuthTypeByApp(authApp);
    QList<int> enabledCandidates;
    for (int authType : candidates)
    {
        if (enabledAuthTypes.contains(authType))
        {
            enabledCandidates << authType;
        }
    }

    // 按认证顺序排序(与模式下认证顺序依赖此序):
    // AuthOrder 中出现的类型按配置顺序在前,未指定的类型随后,密码固定在末尾
    QList<int> result;
    const auto authOrder = m_authConfig->getAuthOrder();
    for (int authType : authOrder)
    {
        if (enabledCandidates.contains(authType))
        {
            result << authType;
        }
    }
    for (int authType : enabledCandidates)
    {
        if (!result.contains(authType))
        {
            result << authType;
        }
    }
    // 密码若已被配置过滤掉,不得在此重新添加;仅在存在时固定移到末尾
    if (result.contains(KAD_AUTH_TYPE_PASSWORD))
    {
        result.removeAll(KAD_AUTH_TYPE_PASSWORD);
        result << KAD_AUTH_TYPE_PASSWORD;
    }

    // Soft* 均不可用时,仍须提供密码入口(仅要求该应用 LoginEnable/UnlockEnable)（MFA功能支持）
    if (!hasSoftMfaFactor && !result.contains(KAD_AUTH_TYPE_PASSWORD) &&
        m_authConfig->getAuthTypeEnabledForApp(KAD_AUTH_TYPE_PASSWORD,
                                               static_cast<KADAuthApplication>(authApp)))
    {
        result << KAD_AUTH_TYPE_PASSWORD;
        KLOG_INFO() << "GetAuthTypeByAppEx: no soft MFA factors,"
                    << "fallback password despite Password.Enable=false";
    }

    KLOG_INFO() << "GetAuthTypeByAppEx: candidates:" << candidates
                << "result:" << result;
    return result;
}

int AuthManager::QueryAuthApp(const QString &pamServiceName)
{
    static QMap<QString, int> pamAuthAppMap = {{"lightdm", KAD_AUTH_APPLICATION_LOGIN},
                                               {"sshd", KAD_AUTH_APPLICATION_LOGIN},
                                               {"kiran-screensaver", KAD_AUTH_APPLICATION_UNLOCK},
                                               {"polkit-1", KAD_AUTH_APPLICATION_EMPOWERMENT},
                                               {"sudo", KAD_AUTH_APPLICATION_EMPOWERMENT},
                                               {"gdm-password", KAD_AUTH_APPLICATION_LOGIN},
                                               {"gnome-screensaver", KAD_AUTH_APPLICATION_UNLOCK}};

    int authApp = KAD_AUTH_APPLICATION_NONE;

    auto iter = pamAuthAppMap.find(pamServiceName);
    if (iter != pamAuthAppMap.end())
    {
        authApp = iter.value();
    }

    KLOG_DEBUG("query auth application by service(%s) result:%d", pamServiceName.toStdString().c_str(), authApp);
    return authApp;
}

void AuthManager::onNameLost(const QString &serviceName)
{
    this->m_serviceWatcher->removeWatchedService(serviceName);

    // 一般会话不会特别多，所以直接遍历
    QList<Session *> deletedSessions;
    for (auto session : this->m_sessions)
    {
        if (session->getServiceName() == serviceName)
        {
            deletedSessions.push_back(session);
        }
    }

    for (auto session : deletedSessions)
    {
        KLOG_DEBUG() << QString("caller name %1 lost,destory session %2").arg(serviceName).arg(session->getID());
        this->destroySessionInternal(session->getSessionID());
    }
}

CHECK_AUTH_WITH_2ARGS(AuthManager, SetDrivereEnabled, onSetDriverEnabled, AUTH_USER_ADMIN, const QString &, bool);
CHECK_AUTH_WITH_2ARGS(AuthManager, SetAuthTypeEnabled, onSetAuthTypeEnabled, AUTH_USER_ADMIN, int, bool);
CHECK_AUTH_WITH_3ARGS(AuthManager, SetAuthTypeEnabledForApp, onSetAuthTypeEnabledForApp, AUTH_USER_ADMIN, int, int, bool);

void AuthManager::init()
{
    auto systemConnection = QDBusConnection::systemBus();
    if (!systemConnection.registerService(KAD_MANAGER_DBUS_NAME))
    {
        KLOG_WARNING() << "failed to register dbus name: " << KAD_MANAGER_DBUS_NAME;
    }

    if (!systemConnection.registerObject(KAD_MANAGER_DBUS_OBJECT_PATH, this))
    {
        KLOG_WARNING() << "can't register object:" << systemConnection.lastError();
    }

    this->m_serviceWatcher->setConnection(systemConnection);
    this->m_serviceWatcher->setWatchMode(QDBusServiceWatcher::WatchForUnregistration);
    connect(this->m_serviceWatcher, SIGNAL(serviceUnregistered(const QString &)), this, SLOT(onNameLost(const QString &)));
    connect(m_authConfig, SIGNAL(defaultDeviceChanged(int, QString)), this, SIGNAL(defaultDeviceChanged(int, QString)));
}

QString AuthManager::calcAction(const QString &originAction)
{
    return AUTH_USER_ADMIN;
}

int32_t AuthManager::generateSessionID()
{
    // 最多生成10次，超过次数则返回失败
    for (int i = 0; i <= 10; ++i)
    {
#if (QT_VERSION >= QT_VERSION_CHECK(5, 10, 0))
        auto sessionID = this->m_randomGenerator.bounded(1, MAX_SESSION_ID);
#else
        qsrand(QTime(0, 0, 0).secsTo(QTime::currentTime()));
        auto sessionID = qrand() % MAX_SESSION_ID + 1;
#endif
        auto session = this->m_sessions.value(sessionID, nullptr);
        // KLOG_DEBUG() << "session: " << session << ", sessionID: " << sessionID;
        RETURN_VAL_IF_TRUE(session == nullptr, sessionID);
    }
    return -1;
}

void AuthManager::onSetDriverEnabled(const QDBusMessage &message, const QString &driverName, bool enabled)
{
    if (!DeviceAdaptorFactory::getInstance()->setDrivereEanbled(driverName, enabled))
    {
        DBUS_ERROR_REPLY_ASYNC_AND_RET(message, QDBusError::InternalError, KADErrorCode::ERROR_FAILED);
    }

    auto replyMessage = message.createReply();
    QDBusConnection::systemBus().send(replyMessage);
}

void AuthManager::onSetAuthTypeEnabled(const QDBusMessage &message, int authType, bool enabled)
{
    m_authConfig->setAuthTypeEnable((KADAuthType)authType, enabled);

    auto replyMessage = message.createReply();
    QDBusConnection::systemBus().send(replyMessage);
}

void AuthManager::onSetAuthTypeEnabledForApp(const QDBusMessage &message, int authType, int authApp, bool enabled)
{
    m_authConfig->setAuthTypeEnabledForApp((KADAuthType)authType, (KADAuthApplication)authApp, enabled);

    auto replyMessage = message.createReply();
    QDBusConnection::systemBus().send(replyMessage);
}

}  // namespace Kiran
