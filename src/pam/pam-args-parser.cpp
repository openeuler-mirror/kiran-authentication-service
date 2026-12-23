/**
 * Copyright (c) 2022 ~ 2023 KylinSec Co., Ltd. 
 * kiran-session-manager is licensed under Mulan PSL v2.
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

#include "src/pam/pam-args-parser.h"

#include <QSet>

namespace Kiran
{
// 仅允许通过PAM参数临时扩展以下服务接入，其他服务名一律忽略
static const QSet<QString> allowedExtraServiceName = {
    "sshd",
    "login"};

PAMArgsParser::PAMArgsParser()
{
}

PAMArgsInfo PAMArgsParser::parser(const QStringList &arguments)
{
    PAMArgsInfo argsInfo;
    if (arguments.size() > 0)
    {
        argsInfo.action = arguments.at(0);
    }

    const QString allowServicesPrefix(KAP_ARG_ALLOW_SERVICES_PREFIX);
    for (const auto &argument : arguments)
    {
        if (!argument.startsWith(allowServicesPrefix))
        {
            continue;
        }

        const auto serviceNames = argument.mid(allowServicesPrefix.size()).split(',');
        for (const auto &serviceName : serviceNames)
        {
            const auto trimmedServiceName = serviceName.trimmed();
            if (trimmedServiceName.isEmpty() ||
                !allowedExtraServiceName.contains(trimmedServiceName))
            {
                continue;
            }

            if (!argsInfo.allowedServices.contains(trimmedServiceName))
            {
                argsInfo.allowedServices << trimmedServiceName;
            }
        }
    }

    return argsInfo;
}
}  // namespace Kiran
