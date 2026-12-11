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

#pragma once

#include <QDBusContext>
#include <QDBusMessage>
#include <QDBusObjectPath>
#include <QProcess>

#include "device/device-protocol.h"
#include "kas-authentication-i.h"
#include "lib/feature-data.h"

class SessionAdaptor;
class QEventLoop;
namespace Kiran
{
class DeviceAdaptor;
class User;

class Session : public QObject,
                protected DeviceRequestSource,
                protected QDBusContext
{
    Q_OBJECT
    Q_PROPERTY(int AuthType READ getAuthType)
    Q_PROPERTY(uint ID READ getID)
    Q_PROPERTY(QString RSAPublicKey READ getRSAPublicKey)
    Q_PROPERTY(QString Username READ getUsername)
public:
    enum SessionAuthResult
    {
        SESSION_AUTH_MATCH,               // 特征匹配
        SESSION_AUTH_NOT_MATCH,           // 特征不匹配
        SESSION_AUTH_PASSWD_AUTH_IGNORE,  // 多因子认证模式，放行密码认证
        SESSION_AUTH_NO_DEVICE,           // 不存在该设备
        SESSION_AUTH_CANCEL,              // 认证会话被取消
        SESSION_AUTH_INTERNAL_ERROR,      // 内部错误
        SESSION_AUTH_LAST
    };
    Q_ENUM(SessionAuthResult)

    /**
     * @brief SSH 侧 SOFT_CODE_NO_CAMERA 菜单状态（图形登录/锁屏不走此状态机）
     */
    enum AuthCodeStep
    {
        AUTH_CODE_STEP_SELECT,     // 等待用户选择：申请授权码还是输入授权码
        AUTH_CODE_STEP_INPUT_CODE  // 等待用户输入授权码
    };

public:
    // 如果只允许对特定用户进行认证，则创建对象时需要指定用户名
    Session(uint32_t sessionID,
            const QString &serviceName,
            uint32_t creatorUID,
            const QString &pamServiceName,
            const QString &userName,
            KADAuthApplication authApp,
            QObject *parent = nullptr);
    virtual ~Session();

    uint32_t getSessionID() { return this->m_sessionID; };
    QString getServiceName() { return this->m_serviceName; };
    uint32_t getCreatorUID() const { return this->m_creatorUID; };
    QDBusObjectPath getObjectPath() { return this->m_objectPath; };

    int getAuthType() const;
    uint getID() const;
    QString getRSAPublicKey() const;
    QString getUsername() const;

public Q_SLOTS:  // METHODS
    void ResponsePrompt(const QString &text);
    void SetAuthType(int authType);
    void StartAuth();
    void StopAuth();
    bool GetLoginUserSwitchable();
    void SetLoginUserSwitchable(bool switchable);

Q_SIGNALS:  // SIGNALS
    void AuthFailed();
    void AuthMessage(const QString &text, int type);
    void AuthPrompt(const QString &text, int type);
    void AuthSuccessed(const QString &username);
    void AuthUnavail();

private:
    struct SessionVerifyInfo
    {
        SessionVerifyInfo() : m_inAuth(false),
                              m_requestID(-1),
                              authType(0) {}
        bool m_inAuth;
        int64_t m_requestID;
        QDBusMessage m_dbusMessage;
        QSharedPointer<DeviceAdaptor> deviceAdaptor;
        int32_t authType;
        // 当前已经认证成功的用户，如果未指定认证用户，第一次认证时可以更改用户
        QString m_authenticatedUserName;
    };

private:
    virtual int32_t getPriority();
    virtual int64_t getPID();
    virtual QString getSpecifiedUser();
    virtual void queued(QSharedPointer<DeviceRequest> request);
    virtual void interrupt();
    virtual void cancel();
    virtual void end();
    virtual void onEnrollStatus(const QString &data, int progress, int result, const QString &message) {};
    virtual void onIdentifyStatus(const QString &bid, int result, const QString &message);

private:
    void startPhaseAuth();
    void startUkeyAuth();
    void startFingerprintAuth();
    void startFaceAuth();
    void startSoftFaceAuth();
    void startSoftCodeAuth();
    void startSoftCodeNoCameraAuth();
    void startPasswdAuth();
    void startGeneralAuth(const QString &extraInfo = QString());

    /**
     * @brief 无可用特征时结束本阶段（静默 AuthUnavail）
     *
     * 避免未按压指纹就报「认证失败」；有特征且按压后不匹配仍走正常 NOT_MATCH。
     */
    void skipAuthTypeNoFeature();

    void finishPhaseAuth(SessionAuthResult authResult);
    void finishAuth(SessionAuthResult authResult);

    bool matchUser(int32_t authType, const QString &dataID);

    /**
     * @brief 是否为图形 PAM 服务（登录/锁屏）
     * @return true 表示 lightdm 或 kiran-screensaver
     * @note 图形 SMS 与临时授权码共用输入框交互；SSH 仍走 (1;2) 菜单
     */
    bool isGraphicalPamService() const;

    /**
     * @brief SSH 授权码校验失败后回到 (1;2) 选择菜单；累计达上限则不再重试
     * @return true 表示已重新出菜单，调用方勿结束认证；false 表示次数用尽，应拒绝登录
     * @note 仅 sshd 的 SOFT_CODE_NO_CAMERA 使用；图形侧失败策略与临时授权码一致
     */
    bool retryAuthCodeInputAfterFailure();

    // 校验当前 D-Bus 调用方是否为会话创建者；内部调用返回 true
    bool checkSessionOwner() const;

private Q_SLOTS:
    /** @brief SSH 菜单选「申请」后处理 ks-auth-code-request --auto 退出 */
    void onGencodeProcessFinished(int exitCode, QProcess::ExitStatus exitStatus);
    /** @brief SSH (1;2) 菜单选择响应 */
    void onAuthCodeSelectResponse(const QString &response);
    /** @brief SSH 菜单选「输入」后的授权码响应 */
    void onAuthCodeInputResponse(const QString &response);

private:
    SessionAdaptor *m_dbusAdaptor;
    uint32_t m_sessionID;
    QString m_serviceName;
    uint32_t m_creatorUID;
    QString m_pamServiceName;
    QString m_userName;
    bool m_loginUserSwitchable;
    QDBusObjectPath m_objectPath;
    /* 记录所有剩余的待认证类型，如果是OR模式，当用户没有选择认证类型时，直接取列表中第一个作为默认认证类型;
    如果时AND模式，则按照列表的顺序进行认证，认证成功后则从队列中删除。*/
    QList<int> m_authOrderWaiting;
    // 当前认证的应用类型
    int m_authApplication;
    // 当前使用的认证模式
    int m_authMode;
    // 当前使用的认证类型
    int m_authType;
    SessionVerifyInfo m_verifyInfo;
    std::function<void(const QString &text)> m_waitForResponseFunc;
    /** SSH SOFT_CODE_NO_CAMERA 菜单阶段 */
    AuthCodeStep m_authCodeStep = AUTH_CODE_STEP_SELECT;
    QProcess *m_gencodeProcess;
    qint64 m_authStartMs = 0; /**< StartAuth 时间戳，用于计算认证耗时 */
    /** SSH 菜单无效选择累计次数（满 3 次拒绝登录，不回退密码） */
    int m_invalidAuthCodeChoiceCount = 0;
    /** SSH 授权码校验失败累计次数（空/错误，满 3 次拒绝登录） */
    int m_authCodeVerifyFailCount = 0;
};
}  // namespace Kiran
