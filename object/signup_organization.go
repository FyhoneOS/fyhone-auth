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
	"unicode"

	"github.com/casdoor/casdoor/conf"
	"github.com/casdoor/casdoor/i18n"
	"github.com/casdoor/casdoor/util"
)

func (application *Application) RequiresSignupOrganizationChoice() bool {
	if application == nil {
		return false
	}
	return application.Organization == CasdoorOrganization && application.Name != CasdoorApplication
}

func cloneStrings(src []string) []string {
	if src == nil {
		return nil
	}
	dst := make([]string, len(src))
	copy(dst, src)
	return dst
}

func signupOrganizationName(displayName string) (string, error) {
	var b strings.Builder
	lastHyphen := false
	for _, r := range strings.ToLower(strings.TrimSpace(displayName)) {
		if unicode.IsLetter(r) && r <= unicode.MaxASCII || unicode.IsDigit(r) {
			b.WriteRune(r)
			lastHyphen = false
			continue
		}
		if b.Len() > 0 && !lastHyphen {
			b.WriteByte('-')
			lastHyphen = true
		}
	}

	name := strings.Trim(b.String(), "-")
	if name == "" || CheckUsername(name, "en") != "" || checkReservedOrganizationName(name) != nil {
		name = "org-" + util.GetRandomName()
	}

	for i := 0; i < 8; i++ {
		existing, err := getOrganization("admin", name)
		if err != nil {
			return "", err
		}
		if existing == nil {
			return name, nil
		}
		suffix := util.GetRandomName()
		if len(name)+1+len(suffix) > 100 {
			name = "org-" + suffix
		} else {
			name = name + "-" + suffix
		}
	}

	return "", fmt.Errorf("failed to allocate an organization name")
}

func CreateSignupOrganization(displayName string, application *Application, lang string) (*Organization, error) {
	displayName = strings.TrimSpace(displayName)
	if displayName == "" {
		return nil, fmt.Errorf("%s", i18n.Translate(lang, "account:Organization display name cannot be blank"))
	}
	if len(displayName) > 100 {
		return nil, fmt.Errorf("%s", i18n.Translate(lang, "account:Organization display name is too long"))
	}

	name, err := signupOrganizationName(displayName)
	if err != nil {
		return nil, err
	}

	template, err := getOrganization("admin", application.Organization)
	if err != nil {
		return nil, err
	}

	organization := &Organization{
		Owner:              "admin",
		Name:               name,
		CreatedTime:        util.GetCurrentTime(),
		DisplayName:        displayName,
		PasswordType:       "bcrypt",
		PasswordOptions:    []string{"AtLeast6"},
		CountryCodes:       []string{"US", "ES", "FR", "DE", "GB", "CN", "JP", "KR", "VN", "ID", "SG", "IN"},
		DefaultAvatar:      fmt.Sprintf("%s/img/casbin.svg", conf.GetConfigString("staticBaseUrl")),
		DefaultApplication: application.Name,
		DefaultTokenFormat: "JWT",
		DefaultTokenFields: []string{},
		UserTypes:          []string{},
		Tags:               []string{},
		Languages:          []string{"en", "es", "fr", "de", "ja", "zh", "vi", "pt", "tr", "pl", "uk"},
		InitScore:          2000,
		AccountItems:       GetDefaultAccountItems(),
		BalanceCurrency:    "USD",
		IsTrusted:          false,
	}

	if template != nil {
		if template.PasswordType != "" {
			organization.PasswordType = template.PasswordType
		}
		if len(template.PasswordOptions) > 0 {
			organization.PasswordOptions = cloneStrings(template.PasswordOptions)
		}
		organization.PasswordObfuscatorType = template.PasswordObfuscatorType
		organization.PasswordObfuscatorKey = template.PasswordObfuscatorKey
		organization.PasswordSalt = template.PasswordSalt
		if len(template.CountryCodes) > 0 {
			organization.CountryCodes = cloneStrings(template.CountryCodes)
		}
		if template.DefaultAvatar != "" {
			organization.DefaultAvatar = template.DefaultAvatar
		}
		if template.DefaultTokenFormat != "" {
			organization.DefaultTokenFormat = template.DefaultTokenFormat
		}
		if len(template.Languages) > 0 {
			organization.Languages = cloneStrings(template.Languages)
		}
		if template.InitScore != 0 {
			organization.InitScore = template.InitScore
		}
		organization.UseEmailAsUsername = template.UseEmailAsUsername
	}

	affected, err := AddOrganization(organization)
	if err != nil {
		return nil, err
	}
	if !affected {
		return nil, fmt.Errorf("%s", i18n.Translate(lang, "account:Failed to create organization"))
	}

	return organization, nil
}

func GetAllInvitations() ([]*Invitation, error) {
	invitations := []*Invitation{}
	err := ormer.Engine.Desc("created_time").Find(&invitations)
	if err != nil {
		return invitations, err
	}
	return invitations, nil
}

func FindSignupInvitation(application *Application, code string, lang string) (*Invitation, string) {
	code = strings.TrimSpace(code)
	if application == nil || code == "" {
		return nil, i18n.Translate(lang, "check:Invitation code is invalid")
	}

	var invitations []*Invitation
	var err error
	if application.RequiresSignupOrganizationChoice() {
		invitations, err = GetAllInvitations()
	} else {
		invitations, err = GetInvitations(application.Organization)
	}
	if err != nil {
		return nil, err.Error()
	}

	errMsg := ""
	matches := []*Invitation{}
	for _, invitation := range invitations {
		if invitation.Application != application.Name && invitation.Application != "All" {
			continue
		}
		if isValid, msg := invitation.SimpleCheckInvitationCode(code, lang); isValid {
			matches = append(matches, invitation)
		} else if msg != "" && errMsg == "" {
			errMsg = msg
		}
	}

	if len(matches) == 1 {
		return matches[0], ""
	}
	if errMsg != "" && len(matches) == 0 {
		return nil, errMsg
	}
	return nil, i18n.Translate(lang, "check:Invitation code is invalid")
}
