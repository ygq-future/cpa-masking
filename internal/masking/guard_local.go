package masking

import (
	"regexp"
	"strings"
)

// The built-in guard engine performs local, dependency-free entity detection for
// free-form text. It covers the categories that regex-only masking misses most
// often (personal names, postal addresses, account handles, birth dates) while
// remaining conservative enough to avoid masking ordinary prose.

var (
	reGuardCNNameCtx  = regexp.MustCompile(`(?:姓名|名字|联系人|收件人|签收人|申请人|负责人|经办人|作者|撰文|署名|我叫)[:：\s]*([\p{Han}]{2,4})`)
	reGuardENNameCtx  = regexp.MustCompile(`(?i)\b(?:my name is|name is|contact|author|signed by|regards)[:：\s]+([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,2})\b`)
	reGuardAddressCtx = regexp.MustCompile(`(?:地址|住址|收货地址|家庭住址|公司地址|注册地址|办公地址|address)[:：\s]+([^\n\r，。;；]{6,80})`)
	reGuardCNAddress  = regexp.MustCompile(`[\p{Han}]{2,}(?:省|自治区)[\p{Han}]{0,}(?:市|州|盟)[\p{Han}]{0,}(?:区|县|旗)[^\n\r，。;；]{0,60}(?:路|街|道|巷|弄|号|栋|幢|单元|室)`)
	reGuardAccountCtx = regexp.MustCompile(`(?i)(?:账号|账户|用户名|username|account|user\s*id|userid|handle)[:：\s=]+([A-Za-z0-9_.@\-]{3,40})`)
	reGuardBirthCtx   = regexp.MustCompile(`(?:出生于|生日|出生日期|DOB|date of birth|born)[:：\s]*((?:19|20)\d{2}[-/.年](?:0?[1-9]|1[0-2])[-/.月](?:0?[1-9]|[12]\d|3[01])日?)`)
)

var guardCNNameStopwords = map[string]struct{}{
	"学生": {}, "老师": {}, "同学": {}, "朋友": {}, "客户": {}, "用户": {},
	"经理": {}, "主管": {}, "总监": {}, "助理": {}, "专员": {}, "顾问": {},
	"作者": {}, "读者": {}, "乘客": {}, "司机": {}, "医生": {}, "护士": {},
	"律师": {}, "会计": {}, "工程师": {}, "程序员": {}, "管理员": {}, "负责人": {},
	"联系人": {}, "收件人": {}, "申请人": {}, "公司": {}, "团队": {}, "部门": {},
	"先生": {}, "女士": {}, "小姐": {}, "本人": {}, "对方": {}, "你们": {},
}

// guardSingleSurnames lists frequent one-rune Chinese family names.
const guardSingleSurnames = "赵钱孙李周吴郑王冯陈褚卫蒋沈韩杨朱秦尤许何吕施张孔曹严华金魏陶姜戚谢邹喻柏水窦章云苏潘葛奚范彭郎鲁韦昌马苗凤花方俞任袁柳唐罗薛雷贺倪汤滕殷毕郝邬安常乐于时傅皮齐康伍余元卜顾孟平黄和穆萧尹姚邵湛汪祁毛禹狄米贝明臧计伏成戴谈宋茅庞熊纪舒屈项祝董梁杜阮蓝闵席季麻强贾路娄危江童颜郭梅盛林刁钟徐邱骆高夏蔡田樊胡凌霍虞万支柯管卢莫经房裘缪干解应宗丁宣邓郁单杭洪包诸左石崔吉龚程嵇邢裴陆荣翁荀羊甄曲封储靳汲邴糜松井段富巫乌焦巴弓牧隗山谷车侯宓蓬全郗班仰秋仲伊宫宁仇暴甘钭厉戎祖武符刘景詹束龙叶幸司韶郜黎蓟薄印宿白怀蒲邰从鄂索咸籍赖卓蔺屠蒙池乔阴胥能苍双闻莘党翟谭贡劳逄姬申扶堵冉宰郦雍郤璩桑桂濮牛寿通边扈燕冀郏浦尚农温别庄晏柴瞿阎充慕连茹习宦艾鱼容向古易慎戈廖庾终暨居衡步都耿满弘匡国文寇广禄阙东欧殳沃利蔚越夔隆师巩厍聂晁勾敖融冷訾辛阚那简饶空曾毋沙乜养鞠须丰巢关蒯相查后荆红游竺权逯盖益桓公"

var guardCompoundSurnames = map[string]struct{}{
	"司马": {}, "上官": {}, "欧阳": {}, "夏侯": {}, "诸葛": {}, "东方": {},
	"皇甫": {}, "尉迟": {}, "公孙": {}, "慕容": {}, "长孙": {}, "宇文": {},
	"司徒": {}, "令狐": {},
}

var guardSingleSurnameSet = func() map[rune]struct{} {
	set := make(map[rune]struct{}, len(guardSingleSurnames))
	for _, r := range guardSingleSurnames {
		set[r] = struct{}{}
	}
	return set
}()

// localGuardDetect returns sensitive spans found by the built-in engine.
func localGuardDetect(text string) []Span {
	if text == "" {
		return nil
	}
	spans := make([]Span, 0, 8)

	add := func(start, end int, label string, score float64) {
		if start < 0 || end <= start || end > len(text) {
			return
		}
		spans = append(spans, Span{Start: start, End: end, Label: label, Source: "guard:builtin", Score: score})
	}

	addContextSpans := func(re *regexp.Regexp, label string, score float64, accept func(string) bool) {
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			if len(m) < 4 {
				continue
			}
			raw := text[m[2]:m[3]]
			value := strings.TrimSpace(raw)
			if value == "" || (accept != nil && !accept(value)) {
				continue
			}
			leading := len(raw) - len(strings.TrimLeft(raw, " \t"))
			add(m[2]+leading, m[2]+leading+len(value), label, score)
		}
	}

	addContextSpans(reGuardCNNameCtx, "PERSON", 0.86, looksLikeChinesePersonName)
	addContextSpans(reGuardENNameCtx, "PERSON", 0.82, nil)
	addContextSpans(reGuardAddressCtx, "ADDRESS", 0.84, nil)
	addContextSpans(reGuardAccountCtx, "ACCOUNT", 0.8, nil)
	addContextSpans(reGuardBirthCtx, "DATE", 0.85, nil)

	for _, m := range reGuardCNAddress.FindAllStringIndex(text, -1) {
		add(m[0], m[1], "ADDRESS", 0.78)
	}

	return spans
}

func looksLikeChinesePersonName(value string) bool {
	if _, blocked := guardCNNameStopwords[value]; blocked {
		return false
	}
	runes := []rune(value)
	if len(runes) < 2 || len(runes) > 4 {
		return false
	}
	if len(runes) >= 3 {
		if _, ok := guardCompoundSurnames[string(runes[:2])]; ok {
			return true
		}
	}
	_, ok := guardSingleSurnameSet[runes[0]]
	return ok
}
