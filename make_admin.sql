-- NikoZHK-ға админ беру. Алдымен NikoZHK сайтта тіркеліп, username: NikoZHK деп профиль жасауы керек.

-- 1-қадам: тек осыны іске қосып, дұрыс адам екенін тексеріңіз (аты, username)
select uid, data->>'name' as name, data->>'username' as username
from docs where col = 'profiles' and lower(data->>'username') = 'nikozhk';

-- 2-қадам: дұрыс болса, осыны бөлек іске қосыңыз
insert into roles(user_id, role)
select uid, 'admin' from docs where col = 'profiles' and lower(data->>'username') = 'nikozhk'
on conflict (user_id) do update set role = 'admin';
