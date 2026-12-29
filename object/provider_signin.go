// Copyright 2026 The Casdoor Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package object

import (
	"fmt"
	"strings"

	"github.com/casdoor/casdoor/util"
)

func (application *Application) RequiresCrossOrganizationProviderSignin() bool {
	if application == nil {
		return false
	}
	if application.AllowsUsersOfAnyOrganization() {
		return true
	}
	return application.Name == CasdoorApplication && application.Organization == CasdoorOrganization
}

func filterUsersForApplicationSignin(application *Application, users []*User) ([]*User, error) {
	filtered := []*User{}
	for _, user := range users {
		if user == nil || user.IsDeleted {
			continue
		}
		allowed, err := IsUserOfApplication(user, application)
		if err != nil {
			return nil, err
		}
		if allowed {
			filtered = append(filtered, user)
		}
	}
	return filtered, nil
}

func findUsersByFieldGlobalIgnoreCase(field string, value string) ([]*User, error) {
	if field == "" || value == "" {
		return nil, nil
	}
	column := strings.ToLower(field)
	if column == "" || !util.FilterSQLIdentifier(column) {
		return nil, nil
	}
	users := []*User{}
	err := ormer.Engine.Where(fmt.Sprintf("lower(%s) = ?", column), strings.ToLower(value)).Find(&users)
	if err != nil {
		return nil, err
	}
	return users, nil
}

func GetUsersByThirdPartyLinkGlobal(providerName string, providerId string) ([]*User, error) {
	if providerName == "" || providerId == "" {
		return nil, nil
	}

	links := []*ThirdPartyLink{}
	err := ormer.Engine.Where("provider_name = ? AND provider_id = ?", providerName, providerId).Find(&links)
	if err != nil {
		return nil, err
	}

	users := []*User{}
	for _, link := range links {
		user, userErr := getUser(link.Owner, link.UserName)
		if userErr != nil {
			return nil, userErr
		}
		if user != nil {
			users = append(users, user)
		}
	}
	return users, nil
}

func GetUsersByWechatIdGlobal(openId string, unionId string) ([]*User, error) {
	if unionId == "" {
		unionId = openId
	}
	if openId == "" && unionId == "" {
		return nil, nil
	}

	users := []*User{}
	err := ormer.Engine.Where("wechat = ? OR wechat = ?", openId, unionId).Find(&users)
	if err != nil {
		return nil, err
	}
	return users, nil
}

func GetUsersByProviderAccount(application *Application, organization string, provider *Provider, providerId string, extra map[string]string) ([]*User, error) {
	if application == nil || provider == nil {
		return nil, nil
	}

	var users []*User
	var err error
	crossOrg := application.RequiresCrossOrganizationProviderSignin() && (organization == "" || organization == application.Organization)

	if IsFlexibleCustomProvider(provider.Type) {
		if crossOrg {
			users, err = GetUsersByThirdPartyLinkGlobal(provider.Name, providerId)
		} else {
			user, userErr := GetUserByThirdPartyLink(organization, provider.Name, providerId)
			return singleUserSlice(user), userErr
		}
	} else if provider.Category == "SAML" {
		if crossOrg {
			users, err = GetUsersBySigninIdentifier(providerId)
		} else {
			user, userErr := GetUserByFields(organization, providerId)
			return singleUserSlice(user), userErr
		}
	} else if IsUserProviderField(provider.Type) {
		field := strings.ToLower(provider.Type)
		if crossOrg {
			users, err = findUsersByFieldGlobal(field, providerId)
			if err != nil {
				return nil, err
			}
			if len(users) == 0 && provider.Type == "WeCom" && provider.SubType == "Internal" {
				users, err = findUsersByFieldGlobalIgnoreCase(field, providerId)
			}
			if err != nil {
				return nil, err
			}
			if len(users) == 0 && provider.Type == "WeChat" && extra != nil {
				users, err = GetUsersByWechatIdGlobal(providerId, extra["wechat_unionid"])
			}
		} else {
			user, userErr := GetUserByField(organization, provider.Type, providerId)
			if userErr != nil || user != nil {
				return singleUserSlice(user), userErr
			}
			if provider.Type == "WeCom" && provider.SubType == "Internal" {
				user, userErr = GetUserByFieldIgnoreCase(organization, provider.Type, providerId)
				return singleUserSlice(user), userErr
			}
			if provider.Type == "WeChat" && extra != nil {
				user, userErr = GetUserByWechatUnionId(organization, extra["wechat_unionid"])
				return singleUserSlice(user), userErr
			}
			return nil, nil
		}
	}
	if err != nil {
		return nil, err
	}
	return filterUsersForApplicationSignin(application, users)
}

func GetUsersByProviderBinding(application *Application, organization string, provider *Provider, bindingRule []string, userInfoEmail string, emailVerified bool, phone string, phoneVerified bool, countryCode string, username string, unionId string) ([]*User, error) {
	if application == nil || provider == nil {
		return nil, nil
	}

	crossOrg := application.RequiresCrossOrganizationProviderSignin() && (organization == "" || organization == application.Organization)
	users := []*User{}

	for _, rule := range bindingRule {
		if rule == "Email" && emailVerified && userInfoEmail != "" {
			emailUsers := []*User{}
			if crossOrg {
				found, err := findUsersByFieldGlobal("email", strings.ToLower(userInfoEmail))
				if err != nil {
					return nil, err
				}
				emailUsers = found
			} else {
				user, err := GetUserByEmail(organization, userInfoEmail)
				if err != nil {
					return nil, err
				}
				if user == nil {
					user, err = GetUserByEmail(organization, strings.ToLower(userInfoEmail))
					if err != nil {
						return nil, err
					}
				}
				if user != nil {
					emailUsers = append(emailUsers, user)
				}
			}
			for _, user := range emailUsers {
				if user != nil && (user.EmailVerified || user.RegisterType != "Application Signup") {
					users = append(users, user)
				}
			}
		}

		if rule == "Phone" && phoneVerified && phone != "" {
			if crossOrg {
				found, err := findUsersByFieldGlobal("phone", phone)
				if err != nil {
					return nil, err
				}
				users = append(users, found...)
			} else {
				user, err := GetUserByPhoneAndCountryCode(organization, phone, countryCode)
				if err != nil {
					return nil, err
				}
				if user != nil {
					users = append(users, user)
				}
			}
		}

		if rule == "Name" && username != "" && (provider.Type != "DingTalk" || (unionId != "" && username == unionId)) {
			if crossOrg {
				found, err := findUsersByFieldGlobal("name", username)
				if err != nil {
					return nil, err
				}
				users = append(users, found...)
			} else {
				user, err := GetUserByName(organization, username)
				if err != nil {
					return nil, err
				}
				if user != nil {
					users = append(users, user)
				}
			}
		}

		if len(users) > 0 {
			break
		}
	}

	return filterUsersForApplicationSignin(application, uniqueUsersById(users))
}

func uniqueUsersById(users []*User) []*User {
	return appendUniqueUsers(nil, users)
}

func singleUserSlice(user *User) []*User {
	if user == nil {
		return nil
	}
	return []*User{user}
}

func GetSigninOrganizationsForUsers(users []*User) ([]*SigninOrganization, error) {
	organizations := []*SigninOrganization{}
	seen := map[string]bool{}
	for _, user := range users {
		if user == nil || seen[user.Owner] {
			continue
		}
		organization, err := getOrganization("admin", user.Owner)
		if err != nil {
			return nil, err
		}
		if organization == nil {
			continue
		}
		seen[user.Owner] = true
		displayName := organization.DisplayName
		if displayName == "" {
			displayName = organization.Name
		}
		organizations = append(organizations, &SigninOrganization{
			Name:                   organization.Name,
			DisplayName:            displayName,
			Logo:                   organization.Logo,
			PasswordObfuscatorType: organization.PasswordObfuscatorType,
			PasswordObfuscatorKey:  organization.PasswordObfuscatorKey,
			CountryCodes:           organization.CountryCodes,
			PasswordOptions:        organization.PasswordOptions,
		})
	}
	return organizations, nil
}

func PickUserInOrganization(users []*User, organization string) *User {
	for _, user := range users {
		if user != nil && user.Owner == organization {
			return user
		}
	}
	return nil
}
