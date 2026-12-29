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

	"github.com/casdoor/casdoor/conf"
	"github.com/casdoor/casdoor/util"
)

// SigninOrganization is the public organization info shown after an account is identified.
type SigninOrganization struct {
	Name                   string   `json:"name"`
	DisplayName            string   `json:"displayName"`
	Logo                   string   `json:"logo"`
	PasswordObfuscatorType string   `json:"passwordObfuscatorType"`
	PasswordObfuscatorKey  string   `json:"passwordObfuscatorKey"`
	CountryCodes           []string `json:"countryCodes"`
	PasswordOptions        []string `json:"passwordOptions"`
}

func (application *Application) AllowsUsersOfAnyOrganization() bool {
	if application == nil {
		return false
	}
	if application.IsShared {
		return true
	}
	return application.Organization == CasdoorOrganization && application.Name != CasdoorApplication
}

func findUsersByFieldGlobal(field string, value string) ([]*User, error) {
	if field == "" || value == "" {
		return nil, nil
	}
	if !util.FilterSQLIdentifier(field) {
		return nil, nil
	}

	users := []*User{}
	err := ormer.Engine.Where(fmt.Sprintf("%s = ?", field), value).Find(&users)
	if err != nil {
		return nil, err
	}
	return users, nil
}

func appendUniqueUsers(dst []*User, src []*User) []*User {
	seen := map[string]bool{}
	for _, user := range dst {
		if user != nil {
			seen[user.GetId()] = true
		}
	}
	for _, user := range src {
		if user == nil || user.IsDeleted || seen[user.GetId()] {
			continue
		}
		seen[user.GetId()] = true
		dst = append(dst, user)
	}
	return dst
}

// GetUsersBySigninIdentifier finds every account that can sign in with the given
// username, email, phone, user ID or ID card, across all organizations.
func GetUsersBySigninIdentifier(identifier string) ([]*User, error) {
	identifier = strings.TrimSpace(identifier)
	if identifier == "" {
		return nil, nil
	}

	name := identifier
	if conf.GetConfigBool("isUsernameLowered") {
		name = strings.ToLower(name)
	}

	users, err := findUsersByFieldGlobal("name", name)
	if err != nil {
		return nil, err
	}

	if strings.Contains(identifier, "@") {
		emailUsers, emailErr := findUsersByFieldGlobal("email", strings.ToLower(identifier))
		if emailErr != nil {
			return nil, emailErr
		}
		users = appendUniqueUsers(users, emailUsers)
	}

	nationalPhone, regionCode := util.ParseE164Phone(identifier)
	if regionCode != "" {
		phoneUsers := []*User{}
		err = ormer.Engine.Where("phone = ? AND country_code = ?", nationalPhone, regionCode).Find(&phoneUsers)
		if err != nil {
			return nil, err
		}
		users = appendUniqueUsers(users, phoneUsers)
	} else if nationalPhone != "" && !strings.Contains(identifier, "@") {
		phoneUsers, phoneErr := findUsersByFieldGlobal("phone", nationalPhone)
		if phoneErr != nil {
			return nil, phoneErr
		}
		users = appendUniqueUsers(users, phoneUsers)
	}

	idUsers, err := findUsersByFieldGlobal("id", identifier)
	if err != nil {
		return nil, err
	}
	users = appendUniqueUsers(users, idUsers)

	idCardUsers, err := findUsersByFieldGlobal("id_card", identifier)
	if err != nil {
		return nil, err
	}
	users = appendUniqueUsers(users, idCardUsers)

	return users, nil
}

func GetSigninOrganizations(application *Application, identifier string) ([]*SigninOrganization, error) {
	users, err := GetUsersBySigninIdentifier(identifier)
	if err != nil {
		return nil, err
	}

	organizations := []*SigninOrganization{}
	seen := map[string]bool{}
	for _, user := range users {
		if user == nil || seen[user.Owner] {
			continue
		}

		allowed, allowErr := IsUserOfApplication(user, application)
		if allowErr != nil {
			return nil, allowErr
		}
		if !allowed {
			continue
		}

		organization, orgErr := getOrganization("admin", user.Owner)
		if orgErr != nil {
			return nil, orgErr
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

func GetUniqueConsoleUserBySigninIdentifier(identifier string) (*User, error) {
	users, err := GetUsersBySigninIdentifier(identifier)
	if err != nil {
		return nil, err
	}

	application := &Application{Organization: CasdoorOrganization, Name: CasdoorApplication}
	var matched *User
	for _, user := range users {
		allowed, allowErr := IsUserOfApplication(user, application)
		if allowErr != nil {
			return nil, allowErr
		}
		if !allowed {
			continue
		}
		if matched != nil {
			return nil, fmt.Errorf("the account exists in more than one organization")
		}
		matched = user
	}
	return matched, nil
}

func GetUniqueUserBySigninIdentifier(application *Application, identifier string) (*User, error) {
	users, err := GetUsersBySigninIdentifier(identifier)
	if err != nil {
		return nil, err
	}

	var matched *User
	for _, user := range users {
		if application != nil {
			allowed, allowErr := IsUserOfApplication(user, application)
			if allowErr != nil {
				return nil, allowErr
			}
			if !allowed {
				continue
			}
		}
		if matched != nil {
			return nil, fmt.Errorf("the account exists in more than one organization")
		}
		matched = user
	}
	return matched, nil
}
